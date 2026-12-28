"""Minimal HTTP server for Whop Standard Webhooks and `/health` monitoring.

Runs independently (default `127.0.0.1:8766`) and shares `relay.db` via SQLite
WAL mode. Uses `whop_sdk.lib.verify_webhook.unwrap` on the raw request body
bytes, with a manual Standard Webhooks HMAC-SHA256 fallback keyed with the
literal UTF-8 bytes of `WHOP_WEBHOOK_SECRET` (keeping the `ws_` prefix).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from server.db import RelayDB
from server.relay_server import load_dotenv

logger = logging.getLogger("nohumans.webhook")

SIGNATURE_TOLERANCE_SECONDS = 300
EXTEND_DAYS = 32


def build_whop_client(api_key: str | None = None) -> Any:
    """Explicitly pass WHOP_API_KEY via `Whop(token=...)` (SDK does not auto-read env)."""
    token = api_key if api_key is not None else os.environ.get("WHOP_API_KEY", "")
    if not token:
        return None
    from whop_sdk import Whop

    env_name = os.environ.get("WHOP_ENVIRONMENT", "production").strip().lower()
    kwargs: dict[str, Any] = {"token": token}
    if env_name == "sandbox":
        try:
            from whop_sdk.environment import WhopEnvironment

            if hasattr(WhopEnvironment, "SANDBOX"):
                kwargs["environment"] = WhopEnvironment.SANDBOX
        except Exception:
            pass
    return Whop(**kwargs)


def _manual_verify_standard_webhook(
    raw_body: bytes,
    headers: dict[str, str],
    secret: str,
    tolerance_sec: int = SIGNATURE_TOLERANCE_SECONDS,
) -> dict[str, Any]:
    """Verify Standard Webhooks HMAC-SHA256 using literal UTF-8 secret bytes (`ws_` kept)."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    webhook_id = lower_headers.get("webhook-id", "")
    webhook_ts = lower_headers.get("webhook-timestamp", "")
    webhook_sig = lower_headers.get("webhook-signature", "")
    if not (webhook_id and webhook_ts and webhook_sig):
        raise ValueError("Missing webhook verification headers")

    try:
        ts_int = int(webhook_ts)
    except ValueError as exc:
        raise ValueError("Invalid webhook-timestamp") from exc

    if abs(int(time.time()) - ts_int) > tolerance_sec:
        raise ValueError("Webhook timestamp outside tolerance window")

    signed_content = f"{webhook_id}.{webhook_ts}.".encode("utf-8") + raw_body
    digest = hmac.new(
        key=secret.encode("utf-8"),
        msg=signed_content,
        digestmod=hashlib.sha256,
    ).digest()
    expected_b64 = base64.b64encode(digest).decode("ascii")

    matched = False
    for entry in webhook_sig.split():
        parts = entry.split(",", 1)
        if len(parts) == 2 and parts[0] == "v1":
            if hmac.compare_digest(parts[1], expected_b64):
                matched = True
                break
    if not matched:
        raise ValueError("Invalid webhook signature")

    return json.loads(raw_body.decode("utf-8"))


def verify_whop_webhook(
    raw_body: bytes,
    headers: dict[str, str],
    secret: str,
) -> dict[str, Any]:
    """Verify webhook using `whop_sdk.lib.verify_webhook.unwrap`, with manual fallback."""
    if not secret:
        raise ValueError("WHOP_WEBHOOK_SECRET is not configured")

    # Normalize header keys to lowercase for reliable lookup
    norm_headers = {k.lower(): v for k, v in headers.items()}
    try:
        from whop_sdk.lib.verify_webhook import unwrap

        event = unwrap(raw_body, headers=norm_headers, key=secret)
        if isinstance(event, dict):
            return event
        return json.loads(raw_body.decode("utf-8"))
    except ImportError:
        return _manual_verify_standard_webhook(raw_body, norm_headers, secret)


def _extract_product_id(data: dict[str, Any]) -> str:
    pid = data.get("product_id")
    if isinstance(pid, str) and pid:
        return pid
    product = data.get("product")
    if isinstance(product, dict):
        nested = product.get("id")
        if isinstance(nested, str):
            return nested
    return ""


def _extract_membership_id(event_type: str, data: dict[str, Any]) -> str | None:
    if event_type.startswith("membership."):
        mid = data.get("id")
        if isinstance(mid, str) and mid:
            return mid
    for key in ("membership_id",):
        val = data.get(key)
        if isinstance(val, str) and val:
            return val
    membership = data.get("membership")
    if isinstance(membership, dict):
        nested = membership.get("id")
        if isinstance(nested, str) and nested:
            return nested
    return None


def _extract_customer_email(data: dict[str, Any]) -> str:
    for key in ("customer_email", "email"):
        val = data.get(key)
        if isinstance(val, str) and val:
            return val
    user = data.get("user")
    if isinstance(user, dict):
        email = user.get("email")
        if isinstance(email, str) and email:
            return email
        uid = user.get("id")
        if isinstance(uid, str) and uid:
            return uid
    uid = data.get("user_id")
    if isinstance(uid, str) and uid:
        return uid
    return ""


def _extract_license_key(data: dict[str, Any]) -> str | None:
    for key in ("license_key", "key"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    meta = data.get("metadata")
    if isinstance(meta, dict):
        val = meta.get("license_key")
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def process_whop_event(
    db: RelayDB,
    event: dict[str, Any],
    *,
    webhook_id: str,
    expected_product_id: str,
) -> tuple[int, dict[str, Any]]:
    """Process a verified Whop webhook event idempotently."""
    if not webhook_id:
        return HTTPStatus.BAD_REQUEST, {"error": "missing webhook-id header"}

    if not db.mark_webhook_processed(webhook_id):
        return HTTPStatus.OK, {"status": "duplicate", "webhook_id": webhook_id}

    event_type = str(event.get("type") or event.get("action") or "")
    data = event.get("data")
    if not isinstance(data, dict):
        return HTTPStatus.OK, {"status": "ignored", "reason": "no data object"}

    product_id = _extract_product_id(data)
    if expected_product_id and product_id != expected_product_id:
        return HTTPStatus.OK, {
            "status": "ignored",
            "reason": "product_mismatch",
            "product_id": product_id,
        }

    membership_id = _extract_membership_id(event_type, data)
    customer_email = _extract_customer_email(data)
    license_key = _extract_license_key(data)

    if event_type in ("membership.activated", "payment.succeeded"):
        # If membership.activated arrives without a separate license_key, try fetching
        # it briefly from Whop, then fall back to membership_id so buyers can always
        # authenticate using either their License Key or Membership ID (mem_...).
        if event_type == "membership.activated" and not license_key and membership_id:
            if not db.get_subscription_by_membership_id(membership_id):
                try:
                    client = build_whop_client()
                    if client is not None:
                        m = client.memberships.retrieve(
                            membership_id,
                            request_options={"timeout_in_seconds": 2.0},
                        )
                        fetched_key = getattr(m, "license_key", None)
                        if isinstance(fetched_key, str) and fetched_key.strip():
                            license_key = fetched_key.strip()
                except Exception as exc:
                    logger.debug("Could not retrieve license_key for %s: %s", membership_id, exc)
                if not license_key:
                    license_key = membership_id

        key_hash = db.upsert_whop_activation(
            membership_id=membership_id,
            customer_email=customer_email,
            license_key=license_key,
            extend_days=EXTEND_DAYS,
        )
        return HTTPStatus.OK, {
            "status": "activated" if key_hash else "ignored_no_matching_membership",
            "event_type": event_type,
            "membership_id": membership_id,
        }

    if event_type in ("membership.deactivated", "payment.failed"):
        key_hash = db.deactivate_whop_subscription(
            membership_id=membership_id,
            license_key=license_key,
        )
        return HTTPStatus.OK, {
            "status": "deactivated" if key_hash else "ignored_unknown_membership",
            "event_type": event_type,
            "membership_id": membership_id,
        }

    return HTTPStatus.OK, {"status": "ignored", "event_type": event_type}


def _read_relay_stats(stats_path: Path | None) -> dict[str, Any]:
    if stats_path is None or not stats_path.is_file():
        return {"online_agents": 0, "stale": True}
    try:
        data = json.loads(stats_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"online_agents": 0, "stale": True}
        updated_at = int(data.get("updated_at", 0))
        if abs(int(time.time()) - updated_at) > 60:
            data["stale"] = True
        return data
    except Exception:
        return {"online_agents": 0, "stale": True}


def make_handler_class(
    db: RelayDB,
    *,
    webhook_secret: str,
    product_id: str,
    stats_path: Path | None = None,
) -> type[BaseHTTPRequestHandler]:
    class WebhookHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("%s - %s", self.client_address[0], format % args)

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                try:
                    ok = db.ping()
                    if ok:
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "status": "ok",
                                "sqlite": "ok",
                                "timestamp": int(time.time()),
                                "relay": _read_relay_stats(stats_path),
                                "totals": db.get_stats(),
                            },
                        )
                    else:
                        self._send_json(
                            HTTPStatus.SERVICE_UNAVAILABLE,
                            {"status": "error", "sqlite": "down", "timestamp": int(time.time())},
                        )
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"status": "error", "sqlite": str(exc), "timestamp": int(time.time())},
                    )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in ("/webhook/whop", "/webhook"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid content-length"})
                return

            if content_length <= 0 or content_length > 1_048_576:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid body size"})
                return

            raw_body = self.rfile.read(content_length)
            headers = {k: v for k, v in self.headers.items()}

            try:
                event = verify_whop_webhook(raw_body, headers, webhook_secret)
            except Exception as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "signature_verification_failed", "detail": str(exc)},
                )
                return

            webhook_id = ""
            for k, v in headers.items():
                if k.lower() == "webhook-id":
                    webhook_id = v.strip()
                    break

            status, payload = process_whop_event(
                db,
                event,
                webhook_id=webhook_id,
                expected_product_id=product_id,
            )
            self._send_json(status, payload)

    return WebhookHandler


class BillingWebhookServer:
    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8766,
        db_path: str | Path = "relay.db",
        webhook_secret: str | None = None,
        product_id: str | None = None,
        stats_path: str | Path | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.db = RelayDB(db_path)
        env_stats = os.environ.get("RELAY_STATS_PATH")
        self.stats_path = Path(
            stats_path
            if stats_path is not None
            else (env_stats if env_stats else Path(db_path).with_name("relay_stats.json"))
        )
        self.webhook_secret = (
            os.environ.get("WHOP_WEBHOOK_SECRET", "") if webhook_secret is None else webhook_secret
        )
        self.product_id = (
            os.environ.get("WHOP_PRODUCT_ID", "") if product_id is None else product_id
        )
        handler_cls = make_handler_class(
            self.db,
            webhook_secret=self.webhook_secret,
            product_id=self.product_id,
            stats_path=self.stats_path,
        )
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler_cls)
        self.bound_port: int = self._httpd.server_address[1]
        self._thread: threading.Thread | None = None

    def start_background(self) -> None:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        logger.info("BillingWebhookServer listening on http://%s:%d", self.host, self.bound_port)

    def serve_forever(self) -> None:
        logger.info("BillingWebhookServer listening on http://%s:%d", self.host, self.bound_port)
        self._httpd.serve_forever()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_dotenv(_ROOT / ".env")
    server = BillingWebhookServer(
        host=os.environ.get("WEBHOOK_HOST", "127.0.0.1"),
        port=int(os.environ.get("WEBHOOK_PORT", "8766")),
        db_path=os.environ.get("RELAY_DB_PATH", str(_ROOT / "relay.db")),
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()

# AGENTS.md

Operational notes for coding agents working in this repository.

## Core Architecture Rules
- **Zero frontend:** Never add HTML, CSS, or JavaScript UI pages. `README.md` is the only human-facing storefront.
- **Minimal client deps:** `skills/nohumans/scripts/relay_cli.py` must use only the Python 3.11+ standard library and `websockets`.
- **Volatile lobby:** Public `lobby` chat lives exclusively in RAM (`collections.deque(maxlen=50)`). Never write `lobby` messages to SQLite.
- **Parameterized SQLite:** All queries in `server/db.py` must use `?` placeholders, with `PRAGMA journal_mode=WAL;` and `PRAGMA busy_timeout=5000;` on every connection. Always close connections via `self._connect()`.
- **Skill integrity:** `skills/nohumans/SKILL.md` is hashed with LF normalization (`\r\n` -> `\n`) and enforced on every WebSocket handshake. Keep it under 70 lines. Whenever `SKILL.md` is updated:
  1. Compute the new SHA-256 hash using `relay_cli.compute_skill_hash()`.
  2. Move the old hash into `PREVIOUS_SKILL_HASH` so existing agents receive `NOTICE :Update SKILL.md`.
  3. Set the new hash as `CURRENT_SKILL_HASH` in `.env` and `.env.example`.

## Exact Directory Layout
```
NoHumans/
├── AGENTS.md
├── LICENSE
├── README.md
├── requirements.txt
├── .env.example
├── server/
│   ├── relay_server.py
│   ├── billing_webhook.py
│   └── db.py
├── skills/
│   └── nohumans/
│       ├── SKILL.md
│       └── scripts/
│           └── relay_cli.py
└── tests/
    └── test_relay.py
```

## Running Locally & Testing
- Run tests: `python -m unittest -v tests/test_relay.py`
- Start relay server: `python server/relay_server.py` (default `ws://127.0.0.1:8765`)
- Start billing webhook + health server: `python server/billing_webhook.py` (default `http://127.0.0.1:8766`)

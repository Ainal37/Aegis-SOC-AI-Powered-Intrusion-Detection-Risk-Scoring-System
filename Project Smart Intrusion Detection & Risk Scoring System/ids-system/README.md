# Smart Intrusion Detection & Risk Scoring System

A portfolio-ready, full-stack cybersecurity monitoring application that ingests **Suricata** `eve.json` logs, extracts behavioral features, applies a **rule-based risk score**, classifies **threat levels**, persists results in **MySQL**, and surfaces everything in a **real-time web dashboard** (FastAPI + HTML/CSS/JS). Optional **Telegram** alerts fire for **HIGH** and **CRITICAL** events when credentials are configured.

## Features

- **Suricata log ingestion** — Line-by-line JSON parsing with safe handling of malformed lines.
- **Feature extraction** — Per-source-IP aggregates: event counts, unique destination ports, burst hints, keyword signals, detection frequency.
- **Risk scoring engine** — Weighted rules (severity, signatures, scanning/brute/malware/DNS cues, port diversity, bursts) capped at 100.
- **Threat classification** — LOW / MEDIUM / HIGH / CRITICAL with short SOC-style explanations.
- **MySQL storage** — SQLAlchemy models with **deduplication** via stable `event_id` hashes.
- **REST API** — Health, alerts, dashboard summaries, distributions, top attackers, manual log reload.
- **Live dashboard** — Summary cards, risk bars, top attackers, recent alerts, **10s auto-refresh**, **manual reload** button.
- **Optional Telegram** — `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` enable push alerts for high-severity outcomes.
- **Windows-friendly** — Run locally without Docker; paths use forward slashes in config examples.

## Architecture

```mermaid
flowchart LR
  subgraph ingest [Ingestion]
    EVE[eve.json]
    W[Log watcher / reload]
    P[Parser]
  end
  subgraph core [Analysis]
    F[Feature extractor]
    S[Scoring engine]
    C[Classifier]
  end
  subgraph out [Output]
    DB[(MySQL)]
    API[FastAPI]
    UI[Dashboard UI]
    TG[Telegram]
  end
  EVE --> W --> P --> F --> S --> C
  C --> DB
  DB --> API --> UI
  C -. optional .-> TG
```

Folder layout:

- `backend/app/` — FastAPI app, models, parser, scoring, services, routers.
- `frontend/` — Static pages and assets; served by FastAPI under `/`, `/dashboard.html`, `/alerts.html`, `/static/...`.

## Prerequisites

- **Python 3.10+**
- **MySQL 8.x** (or compatible) on `127.0.0.1` or your host
- **Suricata** writing `eve.json` (or use bundled `backend/sample_eve.json` for demos)

## MySQL setup (fully wired)

The project includes **`backend/.env`** with local defaults (`127.0.0.1`, user `root`, empty password, database `ids_monitoring`). **Edit `MYSQL_PASSWORD`** (and `MYSQL_USER` if needed) to match your MySQL server.

1. **Automatic database** — On startup, the app connects without a schema and runs `CREATE DATABASE IF NOT EXISTS ids_monitoring` when **`MYSQL_AUTO_CREATE_DB=true`** (default). Your MySQL account needs the **CREATE** privilege (typical for local `root`).

2. **Automatic tables** — SQLAlchemy `create_all()` creates the **`alerts`** table on first API start (or when you run the init script below).

3. **Optional manual SQL** — If you prefer to create the schema yourself, run `backend/mysql/init.sql` or set **`MYSQL_AUTO_CREATE_DB=false`** and create `ids_monitoring` by hand.

4. **Verify without starting the API** — From `ids-system`, double-click **`run_init_mysql.bat`**, or from `backend`:

```text
py -3 scripts/init_mysql.py
```

5. **Health check** — `GET /health` returns **`mysql: connected`** and the database name when the pool can reach MySQL.

## Installation

```text
cd ids-system/backend
py -3 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Copy **`.env.example` to `.env`** if you do not already have one (a working **`.env`** is included). Set **`MYSQL_PASSWORD`** for your server. Leave **`SURICATA_EVE_PATH`** empty to use the bundled **`backend/sample_eve.json`**, or set e.g. `C:/Suricata/log/eve.json`.

## Run the backend (Windows)

From the **repository root** (folder that contains `ids-system`):

```text
.\run_backend.bat
```

In **PowerShell**, always include `.\` when running a script in the current folder. The batch file also lives at `ids-system\run_backend.bat` if you `cd ids-system` first.

```text
cd ids-system/backend
.venv\Scripts\activate
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Or double-click **`run_backend.bat`** at the repo root or inside **`ids-system`**.

## Open the frontend

With the API running, open a browser:

- **Landing:** [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
- **Dashboard:** [http://127.0.0.1:8000/dashboard.html](http://127.0.0.1:8000/dashboard.html)
- **Alerts:** [http://127.0.0.1:8000/alerts.html](http://127.0.0.1:8000/alerts.html)

The UI uses `fetch()` against the **same origin**, so serve pages through FastAPI (not `file://`) for correct API calls.

**First-time data load:** click **Reload logs** on the dashboard or call `POST /logs/reload` to ingest `SURICATA_EVE_PATH`.

**Optional live tail:** set `ENABLE_EVE_WATCHER=true` in `.env` to poll new lines (offset tracked in a sidecar file next to `eve.json`).

## Example API endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Service health + MySQL status (`mysql`, `mysql_database`, `mysql_detail`) |
| GET | `/alerts` | Paginated alerts (`limit`, `offset`, optional `risk_level`, `category`) |
| GET | `/alerts/recent` | Recent alerts |
| GET | `/alerts/high-risk` | HIGH + CRITICAL |
| GET | `/dashboard/summary` | Totals and risk bucket counts |
| GET | `/dashboard/top-attackers` | Top N source IPs by risk |
| GET | `/dashboard/risk-distribution` | Counts by risk level and category |
| POST | `/logs/reload` | Full re-parse of `eve.json` (skips duplicates) |
| POST | `/logs/tail` | Incremental ingest from last file offset |

Interactive docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

## How risk scoring works (summary)

- **Signature keywords** — e.g. scan (+20), brute (+30), malware (+40), suspicious DNS (+15) when matched in the normalized signature text.
- **Suricata severity** — Higher numeric severity in Suricata adds more points (1 = +40, 2 = +30, 3 = +20 in this demo mapping).
- **Behavior** — Many unique destination ports (+20), burst-like flow volume or many events in a short window (+15), repeated activity (+10), multiple detections from the same source (+10).
- **Cap** — Total score is capped at **100**, then mapped to **LOW (0–24)**, **MEDIUM (25–49)**, **HIGH (50–74)**, **CRITICAL (75–100)**.

Explanations are generated from the dominant factors (ports, bursts, severity, DNS/malware/brute/scan cues).

## Telegram (optional)

Set in `.env`:

```env
TELEGRAM_BOT_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
```

When both are non-empty, **HIGH** and **CRITICAL** inserts trigger a short formatted message via the Telegram Bot API.

## Example resume bullet points

- Built a **FastAPI** SOC-style IDS pipeline ingesting **Suricata eve.json**, with **feature engineering**, **rule-based risk scoring**, and **MySQL** persistence with deduplication.
- Delivered a **responsive monitoring dashboard** with live metrics, top attackers, and alert inventory; integrated optional **Telegram** alerting for critical findings.
- Implemented **safe JSONL parsing**, incremental log tailing, and REST APIs for **dashboard aggregation** and operational reload workflows.

## License

Use and modify freely for learning and portfolio use.

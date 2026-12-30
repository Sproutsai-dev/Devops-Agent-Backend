# Devops-Agent-Backend

FastAPI backend for the operations console: release graphs, operations graphs, policy engine, live Jenkins / Azure / Prometheus / Grafana / GitHub connectors, Key Vault, and the hosted LLM gateway.

Two processes run here. FastAPI (`app/`) holds the data, decisions, mail and Key Vault. The engine (`engine/`, TypeScript) runs chats, releases and every connector. FastAPI starts the engine, keeps it running and passes it the calls of the frontend, the SDLC agent and the sub-agents, so port 8847 is the only address.

Every password, token and service address is here. People sign in with `POST /api/v1/login` and send the JWT they get as `Authorization: Bearer`.

This repo is the **backend**. Clone it next to `Devops-Agent-Ui` and point the UI at this process.

## Clone locally

```bash
git clone https://github.com/Sproutsai-dev/Devops-Agent-Backend.git Devops-Agent-Backend
cd Devops-Agent-Backend
```

## Connect to the backend

1. Copy `.env.example` to `.env` and fill Jenkins, Azure, Mongo, and hosted LLM URLs.
2. Start Mongo, Redis, and the API:

```bash
python3 -m pip install -e ".[dev]"
python3 -m pytest -q
docker compose up -d mongo redis
(cd engine && npm ci && npm run build)   # Node.js 22 or newer; again after a change in engine/
uvicorn app.main:app --host 127.0.0.1 --port 8847
```

Or the whole backend:

```bash
docker compose up --build
```

The console repo then sets:

```
OPS_AGENT_API_URL=http://127.0.0.1:8847
```

Live probes use the URLs in `.env` (or Key Vault). `MOCK_CONNECTORS=true` is for pytest only.

The `x-ops-*` headers are for the engine only and need `OPS_INTERNAL_TOKEN`.

Tests: `python3 -m pytest -q`, `cd engine && npm test`, and the whole system with `python3 scripts/e2e_console.py`.

## Where report files are kept

PDFs and other report documents go to a private iDrive e2 bucket (`devops-agent`, us-west-2), under `reports/<year-month>/`. MongoDB
keeps one row per file in `reports` with its name, size, run and place in the bucket. Chats stay in MongoDB (`app/store/files.py`).

- Save a file with `put("reports", { id: file }, { ..., content_b64, run_id })` in the engine. The API uploads it and never writes
  the content to MongoDB. If iDrive refuses it, the call throws.
- `GET /api/v1/reports/<file>` hands it out: to admins, to who asked for the run, and to signed-in people while its chat is shared.
- The keys are the Key Vault secrets `IDRIVE-E2-ACCESS-KEY` and `IDRIVE-E2-SECRET-KEY`, and the address is `IDRIVE-E2-ENDPOINT`. `.env.example` lists the optional settings.
- Files saved before this open from MongoDB. `python scripts/copy_reports_to_idrive.py` shows them; `--apply` copies them and keeps the MongoDB copy.

## How records are connected

Every record in MongoDB has a field `links` with the records it belongs to, as `collection:id` (for example
`chats:chat-1a2b`). It is filled in when a record is saved (`app/store/links.py`). Records saved before that get their links
when the API starts; `LINK_RECORDS=off` turns that off.

- `GET /api/v1/records/{id}` (admins) returns the record and everything connected to it: chat, messages, runs, decisions,
  approvals, deployments, mails, notices and reports. Any of their ids works. `?brief=1` returns only the ids, links and dates.
- `python scripts/link_records.py` shows how many links are missing and which lead to nothing. It writes only with `--apply`.

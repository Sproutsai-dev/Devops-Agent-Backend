# Devops-Agent-Backend

FastAPI backend for the operations console: release graphs, operations graphs, policy engine, live Jenkins / Azure / Prometheus / Grafana / GitHub connectors, Key Vault, and the hosted LLM gateway.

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

Header `x-ops-role: member|admin` selects the role when `AUTH_MODE=dev`.

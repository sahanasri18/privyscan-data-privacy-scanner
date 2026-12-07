# Phase 3 — API and dashboard

Phase 3 adds a local FastAPI service and a React/Vite dashboard.

## Run the API

From the repository root:

    python -m pip install -e ".[api]"
    uvicorn privyscan.api:app --reload --host 127.0.0.1 --port 8000

Health check: http://127.0.0.1:8000/health

Interactive API documentation: http://127.0.0.1:8000/docs

## Run the dashboard

In a second terminal:

    cd frontend
    npm install
    npm run dev

Open the local Vite address printed in the terminal (normally http://127.0.0.1:5173).

The dashboard sends text to the local API. The API processes it in memory, returns finding metadata and a redacted preview, and does not return matched raw values or write submitted text to disk. The API enforces a 200,000-character request limit.

## API

- GET /health — service status
- POST /api/scan — scan text and optional custom regex rules

The scan response includes finding counts, risk score and level, severity and category counts, match offsets, confidence, rule IDs, masked-value placeholders, and redacted text. It excludes raw matched values.

## Safety and deployment notes

- This configuration is intended for local development and local use.
- CORS is restricted to local Vite development origins.
- Do not expose this development API directly to the public internet.
- Before hosting, add authentication, HTTPS, request throttling, strict origin configuration, monitoring, and a security review.
- Regex matching can miss sensitive data and can produce false positives. Only load custom rules you trust.
- Use synthetic data. PrivyScan is not a legal compliance certification or a replacement for a full data-loss-prevention platform.

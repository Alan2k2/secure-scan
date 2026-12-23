# SecureScan — Website Security Analyzer

A unified, multi-tenant defensive security platform for authorized web applications, source code, databases, CMS deployments, and server infrastructure. Built according to the Nubicus SecureScan Development Blueprint (`securescan.pdf`).

## Repository Structure

```text
.
├── docker-compose.yml       # PostgreSQL 16, Redis 7, Vault (dev), FastAPI, Celery Worker, React UI
├── .env.example             # Local environment variables template
├── securescan-backend/      # FastAPI modular monolith + isolated Celery scanner workers
├── securescan-frontend/     # React + TypeScript + Tailwind CSS dashboard (SecureScan Cloud)
└── securescan-agent/        # Lightweight customer-side local auditing agent (SecureScan Agent)
```

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. Start the full stack:
   ```bash
   docker compose up --build
   ```
3. Run database migrations:
   ```bash
   docker compose exec backend alembic upgrade head
   ```
4. Access the services:
   - **Dashboard (React UI):** http://localhost:5173
   - **API Docs (Swagger/OpenAPI):** http://localhost:8000/docs
   - **HashiCorp Vault UI (dev):** http://localhost:8200 (token: `securescan-dev-root-token`)

## Local Development (Without Docker)

### Backend
```bash
cd securescan-backend
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
pytest
uvicorn app.main:app --reload
```

### Frontend
```bash
cd securescan-frontend
npm install
npm run dev
```

## Security & Operating Boundary

- Every scan requires a verified asset, an approved scope policy, and explicit RBAC authorization.
- Default scans are strictly **passive and non-destructive**.
- Customer credentials (SSH keys, DB audit creds) are stored in **HashiCorp Vault / KMS** via opaque references — never as raw secrets in PostgreSQL.
- Passwords use **Argon2id**, sessions use **HTTP-only cookies**, and MFA (TOTP) is supported out of the box.

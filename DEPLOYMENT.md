# Deployment Guide

## 1. Local Production-Like Deployment (Docker Compose)
```bash
cp .env.example .env
```
Edit `.env`:
```env
TRUSTMESH_ENV=production
TRUSTMESH_DEMO_MODE=false
TRUSTMESH_REQUIRE_AUTH=true
TRUSTMESH_OPERATOR_TOKEN=<generate-32-byte-random-secret>
CORS_ORIGINS=https://your-domain.example
```
Start both services:
```bash
docker compose up --build -d
```
Verify:
```bash
curl http://localhost:8000/api/health
```

## 2. PostgreSQL Migration
Replace `DATABASE_URL` with a PostgreSQL connection string (install `psycopg[binary]` in the image):
```env
DATABASE_URL=postgresql+psycopg://trustmesh:STRONG_PASS@db:5432/trustmesh
```
Tables are created automatically on startup via SQLAlchemy metadata.

## 3. HTTPS & Reverse Proxy
Terminate TLS in front of Nginx/Caddy/Cloudflare using Let's Encrypt or managed certificates:
- Redirect HTTP (80) → HTTPS (443).
- Forward `X-Forwarded-Proto` and `X-Real-IP`.
- Restrict `/api/attacks/*` and `/api/demo/reset` in production deployments or guard them behind `TRUSTMESH_REQUIRE_AUTH=true` and operator RBAC.

## 4. Backups
- **SQLite**: Back up the `trustmesh_data` Docker volume safely using `.backup` command (avoid copying WAL files mid-write).
- **PostgreSQL**: Run scheduled `pg_dump` snapshots with encrypted off-host storage.

## 5. Secrets Hygiene
- Never commit `.env` files.
- Never mount private keys into frontend builds.
- Rotate `TRUSTMESH_OPERATOR_TOKEN` periodically via your secret manager.


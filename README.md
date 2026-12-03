# 🔐 FastAPI JWT Authentication & Authorization API

[![FastAPI CI](https://github.com/aeren-lab/basic-jwt/actions/workflows/test.yml/badge.svg)](https://github.com/aeren-lab/basic-jwt/actions/workflows/test.yml)

A production-ready authentication, session management, and role-based access control (RBAC) backend built with **FastAPI**, **PostgreSQL**, **SQLAlchemy 2.0**, **Alembic**, **PyJWT**, **Argon2**, **Gunicorn**, **Docker**, and **Nginx**.

---

## ✨ Key Features

- **Authentication & Security**
  - Argon2 password hashing (`argon2-cffi`)
  - Short-lived JWT Access Tokens + Single-Use Rotating Refresh Tokens (`jti` revocation)
  - Token revocation blacklist (`revoked_tokens`) with expired-token cleanup
  - Password change, Forgot/Reset password (with user enumeration defense), Email verification, and Account deactivation
- **Authorization (RBAC & Permissions)**
  - Role-based access control (`user`, `moderator`, `admin`)
  - Granular permission dependencies (`read:users`, `write:users`, `delete:users`)
  - Self-demotion protection & CLI admin seeding (`create_admin.py`)
- **Account Protection & Auditing**
  - Multi-device session tracking (`GET /auth/sessions`, `DELETE /auth/sessions/{id}`)
  - Immutable login audit log (`GET /auth/login-history`)
  - IP-based rate limiting (`slowapi`)
  - Account-level brute-force lockout (5 failed attempts $\rightarrow$ 15-minute lockout)
- **Production & DevOps**
  - Multi-stage, non-root `Dockerfile` (`USER appuser`)
  - Multi-container `docker-compose.yml` with private internal DB network (`internal: true`), persistent volume (`postgres_data`), and health checks
  - Automatic Alembic migrations (`start.sh`) + Gunicorn with Uvicorn workers
  - GitHub Actions CI (`ruff` linting + `pytest` against PostgreSQL)
  - Minimal Web UI portal at `/ui`

---

## 🏗️ Architecture

```mermaid
flowchart LR
    Client["Browser / React / /ui"] -->|"HTTP :80"| Nginx["Nginx Reverse Proxy
    (Gzip + X-Forwarded-For)"]
    Nginx -->|"Proxy :8000"| API["FastAPI + Gunicorn
    (Non-root Docker Container)"]
    API -->|"Private Net :5432"| DB[("PostgreSQL 14
    (Persistent Volume)")]
```

### JWT & Refresh Rotation Lifecycle

```mermaid
sequenceDiagram
    participant U as Client
    participant API as FastAPI
    participant DB as PostgreSQL
    U->>API: POST /auth/login (email, password)
    API->>DB: Verify Argon2 hash & lockout, log LoginHistory, create UserSession
    API-->>U: access_token (15m) + refresh_token (7d)
    U->>API: POST /auth/refresh (refresh_token)
    API->>DB: Check jti not revoked & session active -> revoke old jti, rotate session jti
    API-->>U: New access_token + New refresh_token
```

---

## 🚀 Quickstart (Docker Compose)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/aeren-lab/basic-jwt.git
   cd basic-jwt
   ```

2. **Create `.env`:**
   ```env
   DATABASE_URL=postgresql://shijin:your_strong_password@db:5432/basic_jwt
   SECRET_KEY=your_64_char_hex_secret_key
   ALGORITHM=HS256
   ACCESS_TOKEN_EXPIRE_MINUTES=15
   REFRESH_TOKEN_EXPIRE_DAYS=7
   RESET_PASSWORD_TOKEN_EXPIRE_TIME=15
   POSTGRES_USER=shijin
   POSTGRES_PASSWORD=your_strong_password
   POSTGRES_DB=basic_jwt
   ```

3. **Start PostgreSQL + FastAPI (runs Alembic migrations automatically):**
   ```bash
   docker compose up -d --build
   ```

4. **Create your first Admin user:**
   ```bash
   docker compose exec api python create_admin.py
   ```

5. **Open in browser:**
   - **Web Login Portal:** `http://localhost:8000/ui`
   - **Swagger API Docs:** `http://localhost:8000/docs`
   - **Health Check:** `http://localhost:8000/health`

---

## 🧪 Running Tests & Linting Locally

```bash
ruff check .
pytest -v
```

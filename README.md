## 🌐 Live Deployment (Production)

- **Frontend Web App (HTTPS):** https://netguard-platform-heef.vercel.app
- **Backend API (FastAPI):** https://netguard-platform-s2kq-rosy.vercel.app
- **Interactive API Docs (Swagger):** https://netguard-platform-s2kq-rosy.vercel.app/docs
- **Database:** PostgreSQL (Hosted on Neon Serverless)

### 🔑 Demo Accounts (RBAC)
- **Super Admin:** `admin@netguard.io` (Full access & scan execution)
  
 # NetGuard — Cloud Network Reconnaissance & Security Auditing Platform

Full-stack Web Engineering Capstone Project featuring multi-user Role-Based Access Control (RBAC), parallel TCP port reconnaissance, HTTP security header auditing, DNS enumeration, real-time WebSocket notifications, background periodic monitoring, and an interactive analytics dashboard.

## Live Production URLs
- **Frontend (Vercel HTTPS):** `[https://your-netguard-app.vercel.app](https://your-netguard-app.vercel.app)`
- **Backend API (Render HTTPS):** `[https://your-netguard-api.onrender.com](https://your-netguard-api.onrender.com)`
- **Interactive API Docs (Swagger):** `[https://your-netguard-api.onrender.com/docs](https://your-netguard-api.onrender.com/docs)`
- **Health Check Endpoint:** `[https://your-netguard-api.onrender.com/api/health](https://your-netguard-api.onrender.com/api/health)`

## Demo Credentials (3 RBAC Roles)
| Role | Email | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Super Admin** | `admin@netguard.io` | `Admin@123` | Full system access, user role management, target deletion, scanning & reports |
| **Security Analyst** | `analyst@netguard.io` | `Analyst@123` | Add monitored targets, trigger scans, resolve security alerts, view analytics |
| **Standard User** | `user@netguard.io` | `User@123` | Run on-demand scans, view dashboard & paginated history, download audit reports |

## System Architecture & Tech Stack
- **Frontend:** React 18 (Vite), Tailwind CSS, React Router (Protected Routes), Recharts, Lucide Icons.
- **Backend:** Python FastAPI, SQLAlchemy ORM, JWT Authentication (`PyJWT`), `bcrypt` password hashing, WebSockets, Async Background Worker, IP Rate Limiting.
- **Database (8 Normalized Tables):** PostgreSQL (`users`, `workspaces`, `workspace_members`, `targets`, `scans`, `port_results`, `security_audits`, `security_alerts`).
- **Testing & DevOps:** 16 automated integration & RBAC tests (`Pytest`), GitHub Actions CI/CD workflow.

## Local Setup & Running Tests
1. **Backend:**
   ```bash
   cd backend
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   python seed.py
   uvicorn main:app --reload
   ```
2. **Run Automated Tests (16 Tests):**
   ```bash
   cd backend
   pytest -v
   ```
3. **Frontend:**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```

# GramConnect – Digital Complaint Portal (Backend + Frontend)

A FastAPI backend + frontend portal supporting **local SQLite** (zero-config) and **Supabase PostgreSQL + Storage** (permanent cloud persistence on Render).

## Quick Start (Local PC)
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the server:
   ```bash
   python server.py
   ```
3. Open `http://localhost:8000` in your browser.

## Permanent Cloud Storage (Render + Supabase)
Set these environment variables in Render (**Environment** tab) to store all database records and uploaded photos permanently in Supabase:
- `DATABASE_URL`: Your Supabase PostgreSQL connection string (Transaction/Session Pooler URI)
- `SUPABASE_URL`: Your Supabase Project URL (`https://<project-ref>.supabase.co`)
- `SUPABASE_SERVICE_KEY`: Your Supabase `service_role` secret key
- `SUPABASE_BUCKET`: Public storage bucket name (default: `gramconnect-uploads`)

## Optional Environment Variables
- `PORT`: Server port (default: `8000`)
- `GP_ADMIN_USER`: Default member login ID (default: `panchayat01`)
- `GP_ADMIN_PASS`: Default member password (default: `gp12345`)
- `GRAMCONNECT_SECRET`: Signing secret for auth tokens
- `GRAMCONNECT_DB`: Path to local SQLite DB when `DATABASE_URL` is unset (default: `./gramconnect.db`)
- `GRAMCONNECT_UPLOADS`: Local upload directory when Supabase Storage is unset (default: `./uploads`)

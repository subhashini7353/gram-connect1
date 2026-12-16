import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
from urllib.parse import quote

import httpx
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("GRAMCONNECT_DB", BASE_DIR / "gramconnect.db"))
UPLOAD_DIR = Path(os.environ.get("GRAMCONNECT_UPLOADS", BASE_DIR / "uploads"))
STATIC_DIR = BASE_DIR / "static"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://") :]
USE_POSTGRES = bool(DATABASE_URL)

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SERVICE_KEY = os.environ.get("SUPABASE_SERVICE_KEY", "").strip()
SUPABASE_BUCKET = os.environ.get("SUPABASE_BUCKET", "gramconnect-uploads").strip() or "gramconnect-uploads"
USE_SUPABASE_STORAGE = bool(SUPABASE_URL and SUPABASE_SERVICE_KEY)

ADMIN_USER = os.environ.get("GP_ADMIN_USER", "panchayat01")
ADMIN_PASS = os.environ.get("GP_ADMIN_PASS", "gp12345")
SECRET_KEY = os.environ.get("GRAMCONNECT_SECRET", secrets.token_hex(32)).encode("utf-8")
TOKEN_TTL_SECONDS = 60 * 60 * 24  # 24 hours
MAX_IMAGE_BYTES = 3 * 1024 * 1024  # 3 MB

ALLOWED_IMAGE_TYPES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: Optional[str] = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, f"{salt}${expected_hex}")


def q(sql: str) -> str:
    return sql.replace("?", "%s") if USE_POSTGRES else sql


def db_execute(conn, sql: str, params: tuple = ()):
    return conn.execute(q(sql), params)


@contextmanager
def get_db():
    if USE_POSTGRES:
        import psycopg
        from psycopg.rows import dict_row

        conn = psycopg.connect(DATABASE_URL, row_factory=dict_row, prepare_threshold=None)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db() -> None:
    id_pk = "SERIAL PRIMARY KEY" if USE_POSTGRES else "INTEGER PRIMARY KEY AUTOINCREMENT"
    float_type = "DOUBLE PRECISION" if USE_POSTGRES else "REAL"

    statements = [
        f"""
        CREATE TABLE IF NOT EXISTS members (
            id {id_pk},
            user_id TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS shg_users (
            id {id_pk},
            user_id TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS complaints (
            id TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            icon TEXT NOT NULL DEFAULT '📋',
            description TEXT NOT NULL,
            photo_url TEXT NOT NULL,
            address TEXT NOT NULL DEFAULT '',
            latitude {float_type},
            longitude {float_type},
            submitted_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending',
            status_message TEXT NOT NULL,
            accepted_at TEXT,
            solved_at TEXT,
            solved_photo_url TEXT,
            resolution TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS feedback (
            id {id_pk},
            complaint_id TEXT NOT NULL UNIQUE,
            rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
            comment TEXT NOT NULL DEFAULT '',
            submitted_at TEXT NOT NULL,
            FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS shg_groups (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            leader_name TEXT NOT NULL,
            leader_phone TEXT NOT NULL,
            bank_account_number TEXT NOT NULL DEFAULT '',
            account_open_date TEXT NOT NULL DEFAULT '',
            loan_taken {float_type} NOT NULL DEFAULT 0,
            loan_paid {float_type} NOT NULL DEFAULT 0,
            loan_pending {float_type} NOT NULL DEFAULT 0,
            loan_purpose TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS shg_members (
            id {id_pk},
            group_id TEXT NOT NULL,
            name TEXT NOT NULL,
            phone TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (group_id) REFERENCES shg_groups(id) ON DELETE CASCADE
        )
        """,
    ]

    with get_db() as conn:
        for stmt in statements:
            conn.execute(stmt)

        if USE_POSTGRES:
            conn.execute("ALTER TABLE complaints ADD COLUMN IF NOT EXISTS address TEXT NOT NULL DEFAULT ''")
            conn.execute("ALTER TABLE shg_groups ADD COLUMN IF NOT EXISTS bank_account_number TEXT NOT NULL DEFAULT ''")
            conn.execute("ALTER TABLE shg_groups ADD COLUMN IF NOT EXISTS account_open_date TEXT NOT NULL DEFAULT ''")
        else:
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(complaints)").fetchall()}
            if "address" not in cols:
                conn.execute("ALTER TABLE complaints ADD COLUMN address TEXT NOT NULL DEFAULT ''")

            shg_cols = {row["name"] for row in conn.execute("PRAGMA table_info(shg_groups)").fetchall()}
            if "bank_account_number" not in shg_cols:
                conn.execute("ALTER TABLE shg_groups ADD COLUMN bank_account_number TEXT NOT NULL DEFAULT ''")
            if "account_open_date" not in shg_cols:
                conn.execute("ALTER TABLE shg_groups ADD COLUMN account_open_date TEXT NOT NULL DEFAULT ''")

        existing_admin = db_execute(
            conn, "SELECT id FROM members WHERE user_id = ?", (ADMIN_USER,)
        ).fetchone()
        if not existing_admin:
            db_execute(
                conn,
                "INSERT INTO members (user_id, full_name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (ADMIN_USER, "Gram Panchayat Admin", hash_password(ADMIN_PASS), now_iso()),
            )


def create_token(user_id: str, role: str = "member") -> str:
    exp = int(time.time()) + TOKEN_TTL_SECONDS
    payload = f"{user_id}:{role}:{exp}".encode("utf-8")
    sig = hmac.new(SECRET_KEY, payload, hashlib.sha256).hexdigest()
    return f"{user_id}:{role}:{exp}:{sig}"


def verify_token(token: str) -> Optional[dict]:
    parts = token.split(":")
    if len(parts) == 4:
        user_id, role, exp_str, sig = parts
        payload_str = f"{user_id}:{role}:{exp_str}"
    elif len(parts) == 3:
        user_id, exp_str, sig = parts
        role = "member"
        payload_str = f"{user_id}:{exp_str}"
    else:
        return None

    try:
        exp = int(exp_str)
    except ValueError:
        return None
    if time.time() > exp:
        return None
    expected_sig = hmac.new(SECRET_KEY, payload_str.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    return {"user_id": user_id, "role": role}


def _extract_auth(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    token = authorization.split(" ", 1)[1].strip()
    info = verify_token(token)
    if not info:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session. Please log in again.",
        )
    return info


def require_member(authorization: Optional[str] = Header(default=None)) -> str:
    info = _extract_auth(authorization)
    if info["role"] != "member":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Gram Panchayat member access required.",
        )
    return info["user_id"]


def require_shg_or_member(authorization: Optional[str] = Header(default=None)) -> dict:
    info = _extract_auth(authorization)
    if info["role"] not in ("shg", "member"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authentication required.",
        )
    return info


async def save_upload(file: UploadFile, prefix: str) -> str:
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Please select a valid image file.")
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded image is empty.")
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=400, detail="Image must be 3 MB or smaller.")

    ext = ALLOWED_IMAGE_TYPES.get(file.content_type.lower())
    if not ext:
        orig_ext = Path(file.filename or "").suffix.lower()
        ext = orig_ext if orig_ext in {".jpg", ".jpeg", ".png", ".webp", ".gif"} else ".jpg"

    filename = f"{prefix}_{uuid.uuid4().hex[:12]}{ext}"

    if USE_SUPABASE_STORAGE:
        upload_url = f"{SUPABASE_URL}/storage/v1/object/{quote(SUPABASE_BUCKET)}/{quote(filename)}"
        headers = {
            "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
            "apikey": SUPABASE_SERVICE_KEY,
            "Content-Type": file.content_type,
            "x-upsert": "true",
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(upload_url, content=data, headers=headers)
        if resp.status_code not in (200, 201):
            raise HTTPException(
                status_code=502,
                detail="Failed to upload image to cloud storage.",
            )
        return f"{SUPABASE_URL}/storage/v1/object/public/{quote(SUPABASE_BUCKET)}/{quote(filename)}"

    dest = UPLOAD_DIR / filename
    dest.write_bytes(data)
    return f"/uploads/{filename}"


def remove_upload_file(photo_url: Optional[str]) -> None:
    if not photo_url:
        return
    if USE_SUPABASE_STORAGE and photo_url.startswith(f"{SUPABASE_URL}/storage/v1/object/public/"):
        filename = photo_url.rsplit("/", 1)[-1]
        delete_url = f"{SUPABASE_URL}/storage/v1/object/{quote(SUPABASE_BUCKET)}/{quote(filename)}"
        headers = {
            "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
            "apikey": SUPABASE_SERVICE_KEY,
        }
        try:
            httpx.delete(delete_url, headers=headers, timeout=10.0)
        except Exception:
            pass
        return

    if not photo_url.startswith("/uploads/"):
        return
    filename = Path(photo_url).name
    file_path = UPLOAD_DIR / filename
    try:
        if file_path.is_file():
            file_path.unlink()
    except OSError:
        pass


def serialize_complaint(row: dict, fb_row: Optional[dict]) -> dict:
    item = {
        "id": row["id"],
        "category": row["category"],
        "icon": row["icon"],
        "description": row["description"],
        "photo": row["photo_url"],
        "address": row["address"] or "",
        "latitude": row["latitude"],
        "longitude": row["longitude"],
        "submittedAt": row["submitted_at"],
        "status": row["status"],
        "statusMessage": row["status_message"],
        "acceptedAt": row["accepted_at"],
        "solvedAt": row["solved_at"],
        "solvedPhoto": row["solved_photo_url"],
        "resolution": row["resolution"],
        "feedback": None,
    }
    if fb_row:
        item["feedback"] = {
            "rating": fb_row["rating"],
            "comment": fb_row["comment"],
            "submittedAt": fb_row["submitted_at"],
        }
    return item


class LoginRequest(BaseModel):
    userId: str
    password: str


class SignupRequest(BaseModel):
    fullName: str = Field(..., min_length=2, max_length=100)
    userId: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6, max_length=128)


class FeedbackRequest(BaseModel):
    rating: int = Field(..., ge=1, le=5)
    comment: str = Field(default="", max_length=1000)


class MemberInput(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    phone: str = Field(default="")

    def cleaned(self) -> dict:
        name = self.name.strip()
        phone = self.phone.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Member name is required.")
        return {"name": name, "phone": phone}


class GroupCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    leaderName: str = Field(..., min_length=1, max_length=100)
    leaderPhone: str
    members: List[MemberInput]
    bankAccountNumber: str = Field(default="", max_length=50)
    accountOpenDate: str = Field(default="", max_length=20)
    loanTaken: float = Field(default=0, ge=0)
    loanPaid: float = Field(default=0, ge=0)
    loanPending: float = Field(default=0, ge=0)
    loanPurpose: str = Field(default="", max_length=1000)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="GramConnect API", version="1.3.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "database": "postgresql" if USE_POSTGRES else "sqlite",
        "storage": "supabase" if USE_SUPABASE_STORAGE else "local",
        "time": now_iso(),
    }


@app.post("/api/auth/signup", status_code=201)
def signup(body: SignupRequest):
    full_name = body.fullName.strip()
    user_id = body.userId.strip()
    if not full_name:
        raise HTTPException(status_code=400, detail="Full name is required.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,50}", user_id):
        raise HTTPException(
            status_code=400,
            detail="User ID must be 3–50 characters (letters, numbers, _, ., -).",
        )

    with get_db() as conn:
        existing = db_execute(
            conn, "SELECT id FROM members WHERE LOWER(user_id) = LOWER(?)", (user_id,)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="This User ID is already registered. Please choose another.",
            )
        db_execute(
            conn,
            "INSERT INTO members (user_id, full_name, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (user_id, full_name, hash_password(body.password), now_iso()),
        )
    return {"message": "Account created successfully.", "userId": user_id, "fullName": full_name}


@app.post("/api/auth/login")
def login(body: LoginRequest):
    user = body.userId.strip()
    with get_db() as conn:
        row = db_execute(
            conn,
            "SELECT user_id, full_name, password_hash FROM members WHERE user_id = ?",
            (user,),
        ).fetchone()

    valid = False
    if row and verify_password(body.password, row["password_hash"]):
        valid = True
    elif hmac.compare_digest(user, ADMIN_USER) and hmac.compare_digest(body.password, ADMIN_PASS):
        valid = True

    if not valid:
        raise HTTPException(status_code=401, detail="Invalid User ID or Password.")

    token = create_token(user, role="member")
    return {
        "token": token,
        "userId": user,
        "fullName": row["full_name"] if row else "Gram Panchayat Admin",
        "role": "member",
    }


@app.get("/api/auth/me")
def me(user_id: str = Depends(require_member)):
    return {"authenticated": True, "userId": user_id, "role": "member"}


@app.post("/api/shg/auth/signup", status_code=201)
def shg_signup(body: SignupRequest):
    full_name = body.fullName.strip()
    user_id = body.userId.strip()
    if not full_name:
        raise HTTPException(status_code=400, detail="Full name is required.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,50}", user_id):
        raise HTTPException(
            status_code=400,
            detail="User ID must be 3–50 characters (letters, numbers, _, ., -).",
        )

    with get_db() as conn:
        existing = db_execute(
            conn, "SELECT id FROM shg_users WHERE LOWER(user_id) = LOWER(?)", (user_id,)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="This User ID is already registered. Please choose another.",
            )
        db_execute(
            conn,
            "INSERT INTO shg_users (user_id, full_name, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (user_id, full_name, hash_password(body.password), now_iso()),
        )
    return {"message": "SHG account created successfully.", "userId": user_id, "fullName": full_name}


@app.post("/api/shg/auth/login")
def shg_login(body: LoginRequest):
    user = body.userId.strip()
    with get_db() as conn:
        row = db_execute(
            conn,
            "SELECT user_id, full_name, password_hash FROM shg_users WHERE user_id = ?",
            (user,),
        ).fetchone()

    if not row or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid User ID or Password.")

    token = create_token(user, role="shg")
    return {
        "token": token,
        "userId": user,
        "fullName": row["full_name"],
        "role": "shg",
    }


@app.get("/api/shg/auth/me")
def shg_me(info: dict = Depends(require_shg_or_member)):
    return {"authenticated": True, "userId": info["user_id"], "role": info["role"]}


@app.get("/api/complaints")
def list_complaints():
    with get_db() as conn:
        rows = db_execute(
            conn, "SELECT * FROM complaints ORDER BY submitted_at DESC"
        ).fetchall()
        fb_rows = db_execute(conn, "SELECT * FROM feedback").fetchall()
        fb_by_id = {fb["complaint_id"]: fb for fb in fb_rows}
        return {
            "complaints": [
                serialize_complaint(row, fb_by_id.get(row["id"])) for row in rows
            ]
        }


@app.post("/api/complaints", status_code=201)
async def create_complaint(
    category: str = Form(...),
    icon: str = Form("📋"),
    description: str = Form(...),
    address: str = Form(""),
    latitude: Optional[float] = Form(None),
    longitude: Optional[float] = Form(None),
    photo: UploadFile = File(...),
):
    clean_desc = description.strip()
    clean_cat = category.strip()
    clean_addr = address.strip()[:500]
    has_gps = latitude is not None and longitude is not None

    if not clean_cat or not clean_desc:
        raise HTTPException(
            status_code=400,
            detail="Category and description are required.",
        )
    if len(clean_desc) > 2000:
        raise HTTPException(
            status_code=400,
            detail="Description must be 2000 characters or fewer.",
        )
    if not clean_addr and not has_gps:
        raise HTTPException(
            status_code=400,
            detail="Please enter an address or capture your current location.",
        )

    photo_url = await save_upload(photo, "complaint")
    now = datetime.now(timezone.utc)
    rand_num = secrets.randbelow(900000) + 100000
    complaint_id = f"GP-{now.year}-{rand_num}"
    submitted_at = now.isoformat()
    status_msg = "⏳ Complaint is waiting for review by Gram Panchayat Members."

    with get_db() as conn:
        while db_execute(
            conn, "SELECT 1 FROM complaints WHERE id = ?", (complaint_id,)
        ).fetchone():
            rand_num = secrets.randbelow(900000) + 100000
            complaint_id = f"GP-{now.year}-{rand_num}"

        db_execute(
            conn,
            """
            INSERT INTO complaints (
                id, category, icon, description, photo_url,
                address, latitude, longitude, submitted_at, status, status_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?)
            """,
            (
                complaint_id,
                clean_cat,
                icon.strip() or "📋",
                clean_desc,
                photo_url,
                clean_addr,
                latitude,
                longitude,
                submitted_at,
                status_msg,
            ),
        )
        row = db_execute(
            conn, "SELECT * FROM complaints WHERE id = ?", (complaint_id,)
        ).fetchone()
    return {"complaint": serialize_complaint(row, None)}


@app.post("/api/complaints/{complaint_id}/accept")
def accept_complaint(complaint_id: str, _user: str = Depends(require_member)):
    with get_db() as conn:
        row = db_execute(
            conn, "SELECT * FROM complaints WHERE id = ?", (complaint_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Complaint not found.")
        if row["status"] != "Pending":
            raise HTTPException(
                status_code=400,
                detail="Only pending complaints can be accepted.",
            )
        accepted_at = now_iso()
        status_msg = "Complaint Accepted by Gram Panchayat Members"
        db_execute(
            conn,
            """
            UPDATE complaints
            SET status = 'Accepted', accepted_at = ?, status_message = ?
            WHERE id = ?
            """,
            (accepted_at, status_msg, complaint_id),
        )
        updated = db_execute(
            conn, "SELECT * FROM complaints WHERE id = ?", (complaint_id,)
        ).fetchone()
        fb = db_execute(
            conn, "SELECT * FROM feedback WHERE complaint_id = ?", (complaint_id,)
        ).fetchone()
    return {"complaint": serialize_complaint(updated, fb)}


@app.post("/api/complaints/{complaint_id}/solve")
async def solve_complaint(
    complaint_id: str,
    solvedPhoto: UploadFile = File(...),
    resolution: str = Form(""),
    _user: str = Depends(require_member),
):
    with get_db() as conn:
        row = db_execute(
            conn, "SELECT * FROM complaints WHERE id = ?", (complaint_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Complaint not found.")
        if row["status"] != "Accepted":
            raise HTTPException(
                status_code=400,
                detail="Only accepted complaints can be marked as solved.",
            )

    solved_photo_url = await save_upload(solvedPhoto, "solved")
    solved_at = now_iso()
    clean_resolution = resolution.strip()[:1000]
    status_msg = "✅ Complaint work has been completed by the Gram Panchayat."

    with get_db() as conn:
        db_execute(
            conn,
            """
            UPDATE complaints
            SET status = 'Solved', solved_at = ?, solved_photo_url = ?,
                resolution = ?, status_message = ?
            WHERE id = ?
            """,
            (solved_at, solved_photo_url, clean_resolution, status_msg, complaint_id),
        )
        updated = db_execute(
            conn, "SELECT * FROM complaints WHERE id = ?", (complaint_id,)
        ).fetchone()
        fb = db_execute(
            conn, "SELECT * FROM feedback WHERE complaint_id = ?", (complaint_id,)
        ).fetchone()
    return {"complaint": serialize_complaint(updated, fb)}


@app.delete("/api/complaints/{complaint_id}")
def delete_complaint(complaint_id: str, _user: str = Depends(require_member)):
    with get_db() as conn:
        row = db_execute(
            conn,
            "SELECT photo_url, solved_photo_url FROM complaints WHERE id = ?",
            (complaint_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Complaint not found.")
        db_execute(conn, "DELETE FROM complaints WHERE id = ?", (complaint_id,))

    remove_upload_file(row["photo_url"])
    remove_upload_file(row["solved_photo_url"])
    return {"deleted": True, "id": complaint_id}


@app.post("/api/complaints/{complaint_id}/feedback")
def submit_feedback(complaint_id: str, body: FeedbackRequest):
    with get_db() as conn:
        row = db_execute(
            conn, "SELECT * FROM complaints WHERE id = ?", (complaint_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Complaint not found.")
        if row["status"] != "Solved":
            raise HTTPException(
                status_code=400,
                detail="Feedback can only be submitted for solved complaints.",
            )
        existing = db_execute(
            conn, "SELECT 1 FROM feedback WHERE complaint_id = ?", (complaint_id,)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="Feedback has already been submitted for this complaint.",
            )
        submitted_at = now_iso()
        db_execute(
            conn,
            """
            INSERT INTO feedback (complaint_id, rating, comment, submitted_at)
            VALUES (?, ?, ?, ?)
            """,
            (complaint_id, body.rating, body.comment.strip(), submitted_at),
        )
        fb = db_execute(
            conn, "SELECT * FROM feedback WHERE complaint_id = ?", (complaint_id,)
        ).fetchone()
    return {"complaint": serialize_complaint(row, fb)}


@app.get("/api/groups")
def list_groups(_info: dict = Depends(require_shg_or_member)):
    with get_db() as conn:
        groups = db_execute(
            conn, "SELECT * FROM shg_groups ORDER BY created_at DESC"
        ).fetchall()
        members = db_execute(
            conn, "SELECT group_id, name, phone FROM shg_members ORDER BY id ASC"
        ).fetchall()

        members_by_group = {}
        for m in members:
            members_by_group.setdefault(m["group_id"], []).append(
                {"name": m["name"], "phone": m["phone"]}
            )

        result = [
            {
                "id": g["id"],
                "name": g["name"],
                "leaderName": g["leader_name"],
                "leaderPhone": g["leader_phone"],
                "members": members_by_group.get(g["id"], []),
                "bankAccountNumber": g["bank_account_number"],
                "accountOpenDate": g["account_open_date"],
                "loanTaken": g["loan_taken"],
                "loanPaid": g["loan_paid"],
                "loanPending": g["loan_pending"],
                "loanPurpose": g["loan_purpose"],
                "createdAt": g["created_at"],
            }
            for g in groups
        ]
        return {"groups": result}


@app.post("/api/groups", status_code=201)
def create_group(body: GroupCreateRequest, _info: dict = Depends(require_shg_or_member)):
    name = body.name.strip()
    leader_name = body.leaderName.strip()
    leader_phone = body.leaderPhone.strip()

    if not name or not leader_name:
        raise HTTPException(
            status_code=400,
            detail="Group name and leader name are required.",
        )
    if not re.fullmatch(r"[0-9]{10}", leader_phone):
        raise HTTPException(
            status_code=400,
            detail="Enter a valid 10-digit leader phone number.",
        )
    if not body.members:
        raise HTTPException(
            status_code=400,
            detail="Add at least one group member.",
        )
    cleaned_members = [m.cleaned() for m in body.members]

    bank_account_number = body.bankAccountNumber.strip()
    account_open_date = body.accountOpenDate.strip()
    group_id = f"SHG-{int(time.time() * 1000)}"
    created_at = now_iso()

    with get_db() as conn:
        db_execute(
            conn,
            """
            INSERT INTO shg_groups (
                id, name, leader_name, leader_phone,
                bank_account_number, account_open_date,
                loan_taken, loan_paid, loan_pending, loan_purpose, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                group_id,
                name,
                leader_name,
                leader_phone,
                bank_account_number,
                account_open_date,
                body.loanTaken,
                body.loanPaid,
                body.loanPending,
                body.loanPurpose.strip(),
                created_at,
            ),
        )
        for m in cleaned_members:
            db_execute(
                conn,
                "INSERT INTO shg_members (group_id, name, phone) VALUES (?, ?, ?)",
                (group_id, m["name"], m["phone"]),
            )

    return {
        "group": {
            "id": group_id,
            "name": name,
            "leaderName": leader_name,
            "leaderPhone": leader_phone,
            "members": cleaned_members,
            "bankAccountNumber": bank_account_number,
            "accountOpenDate": account_open_date,
            "loanTaken": body.loanTaken,
            "loanPaid": body.loanPaid,
            "loanPending": body.loanPending,
            "loanPurpose": body.loanPurpose.strip(),
            "createdAt": created_at,
        }
    }


@app.delete("/api/groups/{group_id}")
def delete_group(group_id: str, _user: str = Depends(require_member)):
    with get_db() as conn:
        row = db_execute(
            conn, "SELECT id FROM shg_groups WHERE id = ?", (group_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Self Help Group not found.")
        db_execute(conn, "DELETE FROM shg_groups WHERE id = ?", (group_id,))
    return {"deleted": True, "id": group_id}


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run("server:app", host="0.0.0.0", port=port, reload=False)

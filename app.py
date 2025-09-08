
import os
import sqlite3
import re
from datetime import datetime, timedelta
import threading
import time
from uuid import uuid4
from flask import Flask, render_template, request, redirect, url_for, send_file, send_from_directory, abort, after_this_request, session
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
# AES-256 encryption
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64


# Base configuration
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
DB_PATH = os.path.join(BASE_DIR, "app.db")

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB limit
# Prefer HTTPS for generated external URLs and configure QR token TTL
app.config["PREFERRED_URL_SCHEME"] = os.environ.get("PREFERRED_URL_SCHEME", "http")
app.config["QR_TOKEN_MAX_AGE_SECONDS"] = int(os.environ.get("QR_TOKEN_MAX_AGE_SECONDS", "300"))
# Set a secret key for session management (replace with env var in production)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-me")

# Ensure upload folder exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Security: Allowed MIME types and dangerous extensions
ALLOWED_MIME_TYPES = {
    # Images
    "image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/tiff", "image/svg+xml",
    # HEIF/HEIC/AVIF families (some detected via ftyp brands)
    "image/heic", "image/heif", "image/avif",
    # Documents / archives
    "application/pdf", "application/zip", "application/gzip", "application/x-7z-compressed", "application/x-rar-compressed",
    # Legacy Office compound formats (sniff may see as generic compound, we permit via zip+ext fallback)
    "application/msword", "application/vnd.ms-excel",
    # OpenXML Office (usually detected as zip, allowed above)
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    # Audio
    "audio/mpeg", "audio/wav", "audio/ogg", "audio/flac",
    # Video
    "video/mp4", "video/quicktime", "video/webm", "video/x-matroska",
}
DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".js", ".mjs", ".php", ".phtml", ".asp", ".aspx", ".jsp",
    ".sh", ".bash", ".zsh", ".bat", ".cmd", ".com", ".msi", ".ps1", ".vbs",
    ".py", ".rb", ".pl", ".jar"
}


def sniff_magic_mime(header: bytes) -> str:
    """Very lightweight magic-byte sniffing for common safe types; returns MIME or 'application/octet-stream'.
    Note: For some formats (Office OpenXML), detection is 'zip'; we'll allow by pairing with safe extensions.
    """
    if not header:
        return "application/octet-stream"
    h = header
    # PNG
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    # JPEG
    if h.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    # GIF
    if h.startswith(b"GIF87a") or h.startswith(b"GIF89a"):
        return "image/gif"
    # WebP (RIFF....WEBP)
    if len(h) >= 12 and h[:4] == b"RIFF" and h[8:12] == b"WEBP":
        return "image/webp"
    # BMP
    if h.startswith(b"BM"):
        return "image/bmp"
    # TIFF
    if h.startswith(b"II*\x00") or h.startswith(b"MM\x00*"):
        return "image/tiff"
    # QuickTime/MP4/HEIF family (ftyp brand at offset 4)
    if len(h) >= 12 and h[4:8] == b"ftyp":
        # Brand checks can refine (e.g., heic, avif) but treat as mp4-like container here
        return "video/mp4"
    # PDF
    if h.startswith(b"%PDF-"):
        return "application/pdf"
    # ZIP (also docx/xlsx/pptx/odt etc.)
    if h.startswith(b"PK\x03\x04") or h.startswith(b"PK\x05\x06") or h.startswith(b"PK\x07\x08"):
        return "application/zip"
    # GZIP
    if h.startswith(b"\x1f\x8b\x08"):
        return "application/gzip"
    # 7z
    if h.startswith(b"7z\xbc\xaf'\x1c"):
        return "application/x-7z-compressed"
    # RAR (v4 and v5)
    if h.startswith(b"Rar!\x1a\x07\x00") or h.startswith(b"Rar!\x1a\x07\x01\x00"):
        return "application/x-rar-compressed"
    # WAV (RIFF....WAVE)
    if len(h) >= 12 and h[:4] == b"RIFF" and h[8:12] == b"WAVE":
        return "audio/wav"
    # OGG
    if h.startswith(b"OggS"):
        return "audio/ogg"
    # FLAC
    if h.startswith(b"fLaC"):
        return "audio/flac"
    # MP3 (very rough: frame sync 0xFFEx, or ID3 tag)
    if h.startswith(b"ID3") or (len(h) >= 2 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0):
        return "audio/mpeg"
    # WEBM/Matroska
    if h.startswith(b"\x1a\x45\xdf\xa3"):
        return "video/x-matroska"
    return "application/octet-stream"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS uploads (
                id TEXT PRIMARY KEY,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                mimetype TEXT,
                size_bytes INTEGER,
                created_at TEXT NOT NULL,
                downloads INTEGER DEFAULT 0,
                password_hash TEXT,
                expire_at TEXT,
                decoy_stored_name TEXT,
                decoy_original_name TEXT,
                decoy_mimetype TEXT,
                decoy_size_bytes INTEGER,
                max_attempts INTEGER,
                failed_attempts INTEGER DEFAULT 0,
                enc_key TEXT,
                enc_iv TEXT
            )
            """
        )
        conn.commit()

        # Ensure columns exist for older DBs
        cols = {row[1] for row in conn.execute("PRAGMA table_info('uploads')").fetchall()}
        def ensure_col(name, ddl_type):
            if name not in cols:
                try:
                    conn.execute(f"ALTER TABLE uploads ADD COLUMN {name} {ddl_type}")
                    conn.commit()
                except sqlite3.OperationalError:
                    pass
        ensure_col("password_hash", "TEXT")
        ensure_col("expire_at", "TEXT")
        ensure_col("decoy_stored_name", "TEXT")
        ensure_col("decoy_original_name", "TEXT")
        ensure_col("decoy_mimetype", "TEXT")
        ensure_col("decoy_size_bytes", "INTEGER")
        ensure_col("max_attempts", "INTEGER")
        ensure_col("failed_attempts", "INTEGER DEFAULT 0")
        ensure_col("enc_key", "TEXT")
        ensure_col("enc_iv", "TEXT")
    finally:
        conn.close()
# ...existing code...
def pad(data):
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)

def unpad(data):
    pad_len = data[-1]
    return data[:-pad_len]

def encrypt_file_aes256(infile, outfile, key, iv):
    """Encrypt infile to outfile using AES-256-CBC with PKCS#7 padding.
    Ensures a full padding block is always written at EOF, even when
    the plaintext length is a multiple of the block size.
    """
    cipher = AES.new(key, AES.MODE_CBC, iv)
    # Buffer one chunk ahead so we can decide when to pad
    next_chunk = infile.read(4096)
    if next_chunk is None:
        next_chunk = b""
    while True:
        chunk = infile.read(4096)
        if not chunk:
            # Last block: pad and encrypt
            outfile.write(cipher.encrypt(pad(next_chunk)))
            break
        # Stream out the previous chunk as-is (multiple of 16 not required here)
        outfile.write(cipher.encrypt(next_chunk))
        next_chunk = chunk

def decrypt_file_aes256(infile, outfile, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    next_chunk = b''
    while True:
        chunk = infile.read(4096)
        if not chunk:
            if next_chunk:
                outfile.write(unpad(cipher.decrypt(next_chunk)))
            break
        if next_chunk:
            outfile.write(cipher.decrypt(next_chunk))
        next_chunk = chunk


def _secure_delete(path: str, passes: int = 0):
    """Delete file at path. If passes>0, overwrite before unlink (slow)."""
    try:
        if not os.path.exists(path):
            return
        if passes > 0:
            try:
                size = os.path.getsize(path)
                with open(path, 'r+b', buffering=0) as f:
                    for _ in range(passes):
                        f.seek(0)
                        f.write(os.urandom(size))
                        f.flush()
                        os.fsync(f.fileno())
            except Exception:
                # Fallback to unlink even if overwrite fails
                pass
        os.remove(path)
    except Exception:
        pass


def cleanup_expired_and_orphans(secure_passes: int = 0):
    """Remove expired rows/files and orphaned files in uploads dir."""
    now_iso = datetime.utcnow().isoformat(timespec="seconds")
    # 1) Delete expired rows and files
    try:
        conn = get_db()
        expired = conn.execute("SELECT id, stored_name, decoy_stored_name FROM uploads WHERE expire_at IS NOT NULL AND expire_at <= ?", (now_iso,)).fetchall()
        for r in expired:
            try:
                if r["stored_name"]:
                    _secure_delete(os.path.join(app.config["UPLOAD_FOLDER"], r["stored_name"]), secure_passes)
                if r["decoy_stored_name"]:
                    _secure_delete(os.path.join(app.config["UPLOAD_FOLDER"], r["decoy_stored_name"]), secure_passes)
            except Exception:
                pass
            conn.execute("DELETE FROM uploads WHERE id = ?", (r["id"],))
        conn.commit()
    finally:
        try:
            conn.close()
        except Exception:
            pass

    # 2) Remove orphan files not referenced in DB
    try:
        conn = get_db()
        rows = conn.execute("SELECT stored_name, decoy_stored_name FROM uploads").fetchall()
        referenced = set()
        for r in rows:
            if r["stored_name"]:
                referenced.add(r["stored_name"])
            if r["decoy_stored_name"]:
                referenced.add(r["decoy_stored_name"])
    finally:
        try:
            conn.close()
        except Exception:
            pass
    try:
        for name in os.listdir(app.config["UPLOAD_FOLDER"]):
            path = os.path.join(app.config["UPLOAD_FOLDER"], name)
            if os.path.isfile(path) and name not in referenced:
                _secure_delete(path, secure_passes)
    except Exception:
        pass


def start_cleanup_scheduler(interval_seconds: int = None, secure_passes: int = None):
    """Start a background thread that runs cleanup periodically."""
    interval = int(os.environ.get("CLEANUP_INTERVAL_SECONDS", interval_seconds or 300))
    passes = int(os.environ.get("SECURE_DELETE_PASSES", secure_passes or 0))

    def _loop():
        while True:
            try:
                cleanup_expired_and_orphans(secure_passes=passes)
            except Exception:
                pass
            time.sleep(interval)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()


def human_size(num_bytes: int) -> str:
    """Return human readable size."""
    if num_bytes is None:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(num_bytes)
    for unit in units:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} PB"


@app.route("/", methods=["GET"])
def index():
    # Render upload page. If redirected after upload, a link may be provided via query param.
    link = request.args.get("link")
    qr = request.args.get("qr")
    return render_template("index.html", link=link, qr=qr)


@app.route("/upload", methods=["POST"]) 
def upload():
    if "file" not in request.files:
        return render_template("index.html", error="No file part found in request")

    file = request.files["file"]
    if file.filename == "":
        return render_template("index.html", error="No selected file")

    original_name = secure_filename(file.filename)
    if not original_name:
        return render_template("index.html", error="Invalid file name")

    # Reject dangerous extensions regardless of MIME
    _, orig_ext = os.path.splitext(original_name)
    if orig_ext.lower() in DANGEROUS_EXTENSIONS:
        return render_template("index.html", error="This file type is not allowed.")

    # Basic magic-byte sniffing + allowlist
    head = file.stream.read(8192)
    file.stream.seek(0)
    sniffed_mime = sniff_magic_mime(head)
    declared_mime = file.mimetype or "application/octet-stream"

    # Allow by magic-byte allowlist; if generic zip, permit only when extension indicates a known safe Office type
    safe_exts_for_zip = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}
    if sniffed_mime == "application/zip":
        if orig_ext.lower() not in safe_exts_for_zip:
            return render_template("index.html", error="Only standard Office/OpenDocument archives are allowed.")

    # Plain text and CSV have no strong magic; allow by safe extension
    safe_text_exts = {".txt", ".csv", ".log", ".md"}
    if sniffed_mime == "application/octet-stream" and orig_ext.lower() in safe_text_exts:
        pass
    elif sniffed_mime not in ALLOWED_MIME_TYPES:
        return render_template("index.html", error="Unsupported or potentially unsafe file type.")

    # Optional password
    password = request.form.get("password", "").strip()
    password_hash = generate_password_hash(password) if password else None

    # Optional max attempts (for wrong password lockout). Clamp 1..10, or None if not provided
    try:
        max_attempts = request.form.get("max_attempts", "").strip()
        max_attempts = int(max_attempts) if max_attempts else None
    except ValueError:
        max_attempts = None
    if max_attempts is not None:
        max_attempts = max(1, min(10, max_attempts))

    # Create unique ID and stored filename (no extension on disk to reduce execution risk)
    file_id = uuid4().hex
    stored_name = f"{file_id}"
    save_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_name)

    # Expiry (hours), clamp 1..24
    try:
        expire_hours = int(request.form.get("expire_hours", "1"))
    except ValueError:
        expire_hours = 1
    expire_hours = max(1, min(24, expire_hours))
    expire_at = (datetime.utcnow() + timedelta(hours=expire_hours)).isoformat(timespec="seconds")


    # AES-256 key and IV
    enc_key = get_random_bytes(32)  # 256 bits
    enc_iv = get_random_bytes(16)   # 128 bits

    # Encrypt and save file
    with open(save_path, 'wb') as out_f:
        encrypt_file_aes256(file.stream, out_f, enc_key, enc_iv)

    size_bytes = os.path.getsize(save_path) if os.path.exists(save_path) else 0

    # Optional decoy file
    decoy = request.files.get("decoy_file")
    decoy_stored_name = decoy_original_name = decoy_mimetype = None
    decoy_size_bytes = None
    if decoy and getattr(decoy, 'filename', ''):
        safe_decoy_name = secure_filename(decoy.filename)
        if safe_decoy_name:
            # Validate decoy with same rules
            _, d_ext = os.path.splitext(safe_decoy_name)
            if d_ext.lower() in DANGEROUS_EXTENSIONS:
                return render_template("index.html", error="This decoy file type is not allowed.")
            d_head = decoy.stream.read(8192)
            decoy.stream.seek(0)
            d_sniff = sniff_magic_mime(d_head)
            if d_sniff not in ALLOWED_MIME_TYPES:
                return render_template("index.html", error="Unsupported or potentially unsafe decoy file type.")

            decoy_stored_name = f"{file_id}_decoy"
            decoy_path = os.path.join(app.config["UPLOAD_FOLDER"], decoy_stored_name)
            decoy.save(decoy_path)
            decoy_original_name = safe_decoy_name
            decoy_mimetype = d_sniff
            decoy_size_bytes = os.path.getsize(decoy_path) if os.path.exists(decoy_path) else 0

    # Save metadata in DB
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO uploads (id, original_name, stored_name, mimetype, size_bytes, created_at, password_hash, expire_at,
                                 decoy_stored_name, decoy_original_name, decoy_mimetype, decoy_size_bytes,
                                 max_attempts, failed_attempts, enc_key, enc_iv)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_id,
                original_name,
                stored_name,
                sniffed_mime,
                size_bytes,
                datetime.utcnow().isoformat(timespec="seconds"),
                password_hash,
                expire_at,
                decoy_stored_name,
                decoy_original_name,
                decoy_mimetype,
                decoy_size_bytes,
                max_attempts,
                0,
                base64.b64encode(enc_key).decode(),
                base64.b64encode(enc_iv).decode(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    # Generate external link to view page (HTTPS preferred)
    link = url_for("view_file", file_id=file_id, _external=True, _scheme=app.config.get("PREFERRED_URL_SCHEME", "https"))

    # Generate short-lived QR token URL
    s = _get_qr_serializer()
    token = s.dumps({"fid": file_id})
    qr_url = url_for("qr_redirect", token=token, _external=True, _scheme=app.config.get("PREFERRED_URL_SCHEME", "https"))

    # Redirect to index with the generated link displayed and jump to the share link section
    return redirect(url_for("index", link=link, qr=qr_url) + "#share")


def _get_qr_serializer():
    # Separate secret salt for QR tokens
    return URLSafeTimedSerializer(app.secret_key, salt="qr-token-v1")


@app.route("/qr/<token>")
def qr_redirect(token: str):
    """Short-lived token that resolves to the HTTPS view URL.
    Prevents embedding long-lived links directly into QR codes.
    """
    s = _get_qr_serializer()
    max_age = app.config.get("QR_TOKEN_MAX_AGE_SECONDS", 300)
    try:
        data = s.loads(token, max_age=max_age)
        file_id = data.get("fid")
        if not file_id:
            abort(404)
    except (BadSignature, SignatureExpired):
        abort(404)

    return redirect(url_for("view_file", file_id=file_id, _external=True, _scheme=app.config.get("PREFERRED_URL_SCHEME", "https")))


ID_RE = re.compile(r"^[a-f0-9]{32}$")


@app.route("/view/<file_id>", methods=["GET", "POST"]) 
def view_file(file_id: str):
    # Validate file_id format early to avoid probing/DB load
    if not ID_RE.match(file_id):
        return render_template("filenotfound.html", meta={"id": file_id})
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM uploads WHERE id = ?", (file_id,)).fetchone()
    finally:
        conn.close()

    if not row:
        # Show not found page consistently
        return render_template("filenotfound.html", meta={"id": file_id})

    # Expiry check
    now_iso = datetime.utcnow().isoformat(timespec="seconds")
    expire_at = row["expire_at"]
    is_expired = bool(expire_at and expire_at <= now_iso)

    meta = {
        "id": row["id"],
        "original_name": row["original_name"],
        "stored_name": row["stored_name"],
        "mimetype": row["mimetype"],
        "size_bytes": row["size_bytes"],
        "size_human": human_size(row["size_bytes"] or 0),
        "created_at": row["created_at"],
        "has_password": bool(row["password_hash"]),
        "expire_at": expire_at,
        "is_expired": is_expired,
        "max_attempts": row["max_attempts"],
        "failed_attempts": row["failed_attempts"],
    }

    # If expired, show expired page (and cleanup)
    if is_expired:
        # Attempt cleanup (delete row and files)
        try:
            conn = get_db()
            conn.execute("DELETE FROM uploads WHERE id = ?", (file_id,))
            conn.commit()
        finally:
            try:
                conn.close()
            except Exception:
                pass
        try:
            file_path = os.path.join(app.config["UPLOAD_FOLDER"], meta["stored_name"])
            if os.path.exists(file_path):
                os.remove(file_path)
            if row["decoy_stored_name"]:
                decoy_path = os.path.join(app.config["UPLOAD_FOLDER"], row["decoy_stored_name"])
                if os.path.exists(decoy_path):
                    os.remove(decoy_path)
        except Exception:
            pass
        return render_template("filenotfound.html", meta=meta)

    # If password protected, check password on POST
    if meta["has_password"]:
        # If already unlocked in session, show download
        unlocked_key = f"unlocked_{file_id}"
        if session.get(unlocked_key):
            download_url = url_for("download_file", file_id=file_id)
            return render_template("view.html", meta=meta, download_url=download_url, unlocked=True)

        error = None
        if request.method == "POST":
            provided = request.form.get("password", "").strip()
            if provided and check_password_hash(row["password_hash"], provided):
                # Mark session unlocked and show download
                session[unlocked_key] = True
                download_url = url_for("download_file", file_id=file_id)
                return render_template("view.html", meta=meta, download_url=download_url, unlocked=True)
            else:
                # Increment failed attempts if max_attempts is configured
                if row["max_attempts"]:
                    try:
                        conn2 = get_db()
                        conn2.execute(
                            "UPDATE uploads SET failed_attempts = failed_attempts + 1 WHERE id = ?",
                            (file_id,),
                        )
                        conn2.commit()
                        # Fetch updated count
                        updated = conn2.execute("SELECT failed_attempts FROM uploads WHERE id = ?", (file_id,)).fetchone()
                        failed = updated["failed_attempts"] if updated else (row["failed_attempts"] or 0) + 1
                    finally:
                        conn2.close()

                    # If exceeded, expire link and clean up files
                    if failed >= row["max_attempts"]:
                        try:
                            conn3 = get_db()
                            conn3.execute("DELETE FROM uploads WHERE id = ?", (file_id,))
                            conn3.commit()
                        finally:
                            conn3.close()
                        # Remove files
                        try:
                            real_path = os.path.join(app.config["UPLOAD_FOLDER"], row["stored_name"]) if row["stored_name"] else None
                            if real_path and os.path.exists(real_path):
                                os.remove(real_path)
                            if row["decoy_stored_name"]:
                                decoy_path = os.path.join(app.config["UPLOAD_FOLDER"], row["decoy_stored_name"])
                                if os.path.exists(decoy_path):
                                    os.remove(decoy_path)
                        except Exception:
                            pass
                        return render_template("filenotfound.html", meta=meta)

                # Serve decoy without expiring link when under threshold
                if row["decoy_stored_name"]:
                    decoy_name = row["decoy_stored_name"]
                    decoy_original = row["decoy_original_name"] or "decoy"
                    try:
                        return send_from_directory(
                            app.config["UPLOAD_FOLDER"],
                            decoy_name,
                            as_attachment=True,
                            download_name=decoy_original,
                        )
                    except TypeError:
                        return send_from_directory(
                            app.config["UPLOAD_FOLDER"],
                            decoy_name,
                            as_attachment=True,
                        )
                error = "Invalid password"
        # GET or failed POST: prompt for password
        return render_template("view.html", meta=meta, require_password=True, error=error)

    download_url = url_for("download_file", file_id=file_id)
    return render_template("view.html", meta=meta, download_url=download_url, unlocked=True)


@app.route("/download/<file_id>", methods=["GET"]) 
def download_file(file_id: str):
    # Validate file_id format early
    if not ID_RE.match(file_id):
        return render_template("filenotfound.html", meta={"id": file_id})
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM uploads WHERE id = ?", (file_id,)).fetchone()
        if not row:
            return render_template("filenotfound.html", meta={"id": file_id})

        # Expiry check
        now_iso = datetime.utcnow().isoformat(timespec="seconds")
        if row["expire_at"] and row["expire_at"] <= now_iso:
            # Expired: cleanup and show 404
            stored_name_tmp = row["stored_name"]
            decoy_name_tmp = row["decoy_stored_name"]
            conn.execute("DELETE FROM uploads WHERE id = ?", (file_id,))
            conn.commit()
            try:
                file_path_tmp = os.path.join(app.config["UPLOAD_FOLDER"], stored_name_tmp)
                if os.path.exists(file_path_tmp):
                    os.remove(file_path_tmp)
                if decoy_name_tmp:
                    decoy_path_tmp = os.path.join(app.config["UPLOAD_FOLDER"], decoy_name_tmp)
                    if os.path.exists(decoy_path_tmp):
                        os.remove(decoy_path_tmp)
            except Exception:
                pass
            return render_template("filenotfound.html", meta={"id": file_id})

        # If password protected, allow only if unlocked in this session
        if row["password_hash"]:
            unlocked_key = f"unlocked_{file_id}"
            if not session.get(unlocked_key):
                return redirect(url_for("view_file", file_id=file_id))

        stored_name = row["stored_name"]
        original_name = row["original_name"]
        decoy_stored_name = row["decoy_stored_name"]
        # Delete DB record now so the link expires immediately after first download starts
        conn.execute("DELETE FROM uploads WHERE id = ?", (file_id,))
        conn.commit()
    finally:
        conn.close()

    file_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_name)

    # Decrypt and stream file
    enc_key = base64.b64decode(row["enc_key"])
    enc_iv = base64.b64decode(row["enc_iv"])

    from flask import Response

    def generate():
        with open(file_path, 'rb') as f:
            cipher = AES.new(enc_key, AES.MODE_CBC, enc_iv)
            next_chunk = b''
            while True:
                chunk = f.read(4096)
                if not chunk:
                    if next_chunk:
                        yield unpad(cipher.decrypt(next_chunk))
                    break
                if next_chunk:
                    yield cipher.decrypt(next_chunk)
                next_chunk = chunk

    response = Response(generate(), mimetype=row["mimetype"] or "application/octet-stream")
    response.headers["Content-Disposition"] = f"attachment; filename=\"{original_name}\""

    @after_this_request
    def add_redirect(response):
        try:
            response.headers["X-Post-Download-Redirect"] = url_for("view_file", file_id=file_id)
        except Exception:
            pass
        return response

    def _cleanup():
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
            if decoy_stored_name:
                decoy_path = os.path.join(app.config["UPLOAD_FOLDER"], decoy_stored_name)
                if os.path.exists(decoy_path):
                    os.remove(decoy_path)
        except Exception:
            pass

    try:
        response.call_on_close(_cleanup)
    except Exception:
        import threading, time
        def delayed():
            time.sleep(2)
            _cleanup()
        threading.Thread(target=delayed, daemon=True).start()

    return response


# Helper to send decoy and cleanup
def _send_decoy_and_cleanup(file_id: str, row):
    decoy_name = row["decoy_stored_name"]
    if not decoy_name:
        abort(404)

    # Remove DB record immediately so link cannot be reused
    conn = get_db()
    try:
        conn.execute("DELETE FROM uploads WHERE id = ?", (file_id,))
        conn.commit()
    finally:
        conn.close()

    decoy_original = row["decoy_original_name"] or "decoy"
    try:
        resp = send_from_directory(
            app.config["UPLOAD_FOLDER"],
            decoy_name,
            as_attachment=True,
            download_name=decoy_original,
        )
    except TypeError:
        resp = send_from_directory(
            app.config["UPLOAD_FOLDER"],
            decoy_name,
            as_attachment=True,
        )

    decoy_path = os.path.join(app.config["UPLOAD_FOLDER"], decoy_name)
    real_path = os.path.join(app.config["UPLOAD_FOLDER"], row["stored_name"])

    def _cleanup():
        try:
            if os.path.exists(decoy_path):
                os.remove(decoy_path)
            if os.path.exists(real_path):
                os.remove(real_path)
        except Exception:
            pass

    try:
        resp.call_on_close(_cleanup)
    except Exception:
        import threading, time
        def delayed():
            time.sleep(2)
            _cleanup()
        threading.Thread(target=delayed, daemon=True).start()

    return resp



@app.errorhandler(404)
def page_not_found(e):
    # Render custom file not found page for any 404s
    return render_template("filenotfound.html", meta={}), 404


if __name__ == "__main__":
    init_db()
    # Start background cleanup (config via CLEANUP_INTERVAL_SECONDS, SECURE_DELETE_PASSES)
    start_cleanup_scheduler()
    # Use host="0.0.0.0" if you want to access from other devices in the network
    # Disable auto-reloader to avoid unnecessary restarts due to external package changes
    app.run(debug=True, use_reloader=False)
"""
SecureNotes - the remediated version of VulnNotes.

Every fix references the CWE it closes; compare with app/vulnerable/app.py
or read docs/remediation.md for the side-by-side explanation.
"""
import json
import os
import secrets
import sqlite3
import subprocess
import ipaddress
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, request, render_template, redirect, session, abort
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Fix CWE-798: secret comes from the environment, never from source
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# Fix CWE-614 / CWE-1004: hardened session cookie
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# Fix CWE-352: CSRF tokens on every state-changing form
csrf = CSRFProtect(app)

DB_PATH = os.path.join(os.path.dirname(__file__), "notes.db")
SAFE_FILE_DIR = Path(os.environ.get("SAFE_FILE_DIR", "/srv/securenotes/files")).resolve()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
        CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT);
        """
    )
    admin_pw = os.environ.get("ADMIN_PASSWORD")
    if admin_pw:
        # Fix CWE-328: salted, slow password hash (PBKDF2/scrypt via Werkzeug)
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)",
            ("admin", generate_password_hash(admin_pw)),
        )
    conn.commit()
    conn.close()


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


@app.route("/")
def index():
    return render_template("index.html", user=session.get("user"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        # Fix CWE-89: parameterized query
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        if row and check_password_hash(row["password"], password):
            session.clear()
            session["user"] = row["username"]
            return redirect("/notes")
        # Generic error - no user enumeration, no reflected input
        return render_template("login.html", error="Invalid credentials")
    return render_template("login.html")


@app.route("/notes", methods=["GET", "POST"])
def notes():
    user = session.get("user")
    if not user:
        return redirect("/login")
    conn = get_db()
    if request.method == "POST":
        body = request.form.get("body", "")[:2000]
        conn.execute("INSERT INTO notes (owner, body) VALUES (?, ?)", (user, body))
        conn.commit()
    # Fix CWE-639: only the caller's notes
    rows = conn.execute("SELECT * FROM notes WHERE owner = ?", (user,)).fetchall()
    conn.close()
    return render_template("notes.html", notes=rows)


@app.route("/search")
def search():
    # Fix CWE-79: Jinja2 autoescaping (no |safe in template) + CSP header
    return render_template("search.html", q=request.args.get("q", ""))


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Fix CWE-78: strict allow-list validation + argument list, no shell
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        abort(400, "host must be an IP address")
    out = subprocess.run(["ping", "-c", "1", str(ip)], capture_output=True, text=True, timeout=5, check=False)
    return render_template("ping.html", output=out.stdout)


@app.route("/file")
def read_file():
    name = request.args.get("name", "readme.txt")
    # Fix CWE-22: resolve and confirm the path stays inside the allowed directory
    target = (SAFE_FILE_DIR / name).resolve()
    if not target.is_relative_to(SAFE_FILE_DIR) or not target.is_file():
        abort(404)
    return target.read_text()


@app.route("/prefs", methods=["POST"])
def prefs():
    # Fix CWE-502: JSON instead of pickle; data, not code
    try:
        obj = json.loads(request.form.get("data", "{}"))
    except json.JSONDecodeError:
        abort(400)
    return {"loaded": obj}


@app.route("/redirect")
def safe_redirect():
    nxt = request.args.get("next", "/")
    # Fix CWE-601: only same-site relative paths
    parsed = urlparse(nxt)
    if parsed.scheme or parsed.netloc or not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/"
    return redirect(nxt)


if __name__ == "__main__":
    init_db()
    # Fix CWE-489: debug off; run behind gunicorn in production (see Dockerfile)
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)

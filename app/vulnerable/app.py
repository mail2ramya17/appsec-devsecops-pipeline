"""
VulnNotes - a deliberately vulnerable note-taking app.

!!! FOR SECURITY TRAINING AND SCANNER DEMONSTRATION ONLY !!!
Do NOT deploy this to the internet. Each flaw is tagged with its CWE so that
SAST/DAST findings can be mapped back to source in docs/findings-report.md.
"""
import os
import sqlite3
import subprocess
import pickle
import base64
import hashlib

from flask import Flask, request, render_template, redirect, session, make_response

app = Flask(__name__)

# CWE-798: Hard-coded credentials / secret key
app.secret_key = "super-secret-key-123"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # fake, for secret scanners

DB_PATH = os.path.join(os.path.dirname(__file__), "notes.db")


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
    # CWE-328: weak hash (MD5) for passwords
    pw = hashlib.md5(b"admin123").hexdigest()
    conn.execute("INSERT OR IGNORE INTO users (username, password) VALUES ('admin', ?)", (pw,))
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return render_template("index.html", user=session.get("user"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = hashlib.md5(request.form.get("password", "").encode()).hexdigest()
        conn = get_db()
        # CWE-89: SQL injection via string concatenation
        query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
        row = conn.execute(query).fetchone()
        conn.close()
        if row:
            session["user"] = row["username"]
            # CWE-614 / CWE-1004: cookie without Secure / HttpOnly flags
            resp = make_response(redirect("/notes"))
            resp.set_cookie("last_user", username)
            return resp
        return render_template("login.html", error="Invalid credentials for " + username)
    return render_template("login.html")


@app.route("/notes", methods=["GET", "POST"])
def notes():
    # CWE-352: no CSRF protection on state-changing POST
    if request.method == "POST":
        conn = get_db()
        conn.execute("INSERT INTO notes (owner, body) VALUES (?, ?)", (session.get("user", "anon"), request.form["body"]))
        conn.commit()
        conn.close()
    conn = get_db()
    rows = conn.execute("SELECT * FROM notes").fetchall()  # CWE-639: no ownership check (IDOR)
    conn.close()
    return render_template("notes.html", notes=rows)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # CWE-79: reflected XSS (rendered with |safe in template)
    return render_template("search.html", q=q)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # CWE-78: OS command injection
    out = subprocess.check_output("ping -c 1 " + host, shell=True, stderr=subprocess.STDOUT)
    return "<pre>" + out.decode() + "</pre>"


@app.route("/file")
def read_file():
    name = request.args.get("name", "readme.txt")
    # CWE-22: path traversal
    with open(os.path.join("/tmp", name)) as fh:
        return fh.read()


@app.route("/prefs", methods=["POST"])
def prefs():
    # CWE-502: insecure deserialization
    data = base64.b64decode(request.form["data"])
    obj = pickle.loads(data)
    return "Loaded preferences: " + str(obj)


@app.route("/redirect")
def open_redirect():
    # CWE-601: open redirect
    return redirect(request.args.get("next", "/"))


if __name__ == "__main__":
    init_db()
    # CWE-489: debug mode enabled
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=True)

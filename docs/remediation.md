# Remediation guide: vulnerable to secure

Each section shows the vulnerable pattern, the fix applied in `app/secure/app.py`, and why the fix works.

## CWE-89: SQL injection
```diff
- query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
- row = conn.execute(query).fetchone()
+ row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
+ if row and check_password_hash(row["password"], password): ...
```
Parameters are sent separately from the SQL text, so input can never change the query structure.

## CWE-78: OS command injection
```diff
- subprocess.check_output("ping -c 1 " + host, shell=True)
+ ip = ipaddress.ip_address(host)            # allow-list: must parse as an IP
+ subprocess.run(["ping", "-c", "1", str(ip)], timeout=5)
```
No shell means no metacharacter interpretation, and the allow-list rejects anything that isn't an IP address.

## CWE-79: Cross-site scripting
```diff
- <p>Results for: {{ q|safe }}</p>
+ <p>Results for: {{ q }}</p>
```
The fix also adds a `Content-Security-Policy` header as defense in depth.

## CWE-22: Path traversal
```diff
- open(os.path.join("/tmp", name))
+ target = (SAFE_FILE_DIR / name).resolve()
+ if not target.is_relative_to(SAFE_FILE_DIR): abort(404)
```

## CWE-502: Insecure deserialization
```diff
- obj = pickle.loads(base64.b64decode(request.form["data"]))
+ obj = json.loads(request.form.get("data", "{}"))
```

## CWE-798: Hard-coded secrets
```diff
- app.secret_key = "super-secret-key-123"
+ app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
```
Gitleaks in CI blocks new secrets, and any secret that was ever committed must be **rotated**, not just deleted.

## CWE-328: Weak password hashing
`hashlib.md5` is replaced by `werkzeug.security.generate_password_hash` (salted, iterated).

## CWE-352: CSRF
`Flask-WTF`'s `CSRFProtect` is enabled, and every form includes `{{ csrf_token() }}`.

## CWE-639: IDOR
```diff
- SELECT * FROM notes
+ SELECT * FROM notes WHERE owner = ?
```

## CWE-601: Open redirect
Only relative, same-site paths are allowed. Anything with a scheme, a host, or a leading `//` falls back to `/`.

## Cookies and headers (CWE-1004, CWE-614, CWE-693)
`SESSION_COOKIE_SECURE`, `HTTPONLY`, and `SAMESITE=Lax` are set, and an `after_request` hook adds CSP, XFO,
nosniff, Referrer-Policy and HSTS.

## CWE-489: Debug mode
`debug=False`, and the container runs under gunicorn as a non-root user.

## CWE-1395: Vulnerable dependencies
Dependencies are upgraded to maintained versions, Dependabot raises weekly PRs, and Snyk fails the build on
high or critical CVEs.

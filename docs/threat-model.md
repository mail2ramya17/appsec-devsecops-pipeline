# Threat model (STRIDE): Notes app

```
[Browser] --HTTPS--> [Flask app (gunicorn)] --> [SQLite]
                            |
                            +--> [OS: ping]   +--> [Filesystem: /srv/securenotes/files]
Trust boundaries: Internet | app container | host OS
```

| STRIDE | Threat | Entry point | Control (secure app) | Verified by |
|---|---|---|---|---|
| **S**poofing | Login bypass via SQLi; forged session via a known secret key | `/login`, session cookie | Parameterized SQL; secret key from env | CodeQL, Checkmarx, Burp Repeater, Gitleaks |
| **T**ampering | CSRF note creation; pickle object injection | `/notes`, `/prefs` | CSRF tokens; JSON only | ZAP 10202, Semgrep |
| **R**epudiation | No audit trail of logins | `/login` | *Backlog: structured auth logging* | Manual review |
| **I**nformation disclosure | IDOR, path traversal, debug tracebacks | `/notes`, `/file` | Owner scoping; path confinement; debug off | Burp (manual), ZAP, Semgrep |
| **D**enial of service | Werkzeug multipart DoS CVE | All POST routes | Upgraded Werkzeug; gunicorn workers | Snyk, Trivy |
| **E**levation of privilege | Command injection to RCE as container user | `/ping` | IP allow-list, no shell, non-root user | CodeQL, Checkmarx, Burp |

# Findings report: VulnNotes (`app/vulnerable`)

**Scope:** `app/vulnerable` source, container image, and running app at `http://localhost:5000` (lab only).
**Method:** automated SAST, SCA, secrets scanning and DAST in CI, plus manual verification in Burp Suite Professional.

## Coverage matrix: which tool catches what

| ID | Finding | CWE | OWASP 2021 | Severity | Semgrep | CodeQL | Checkmarx | Snyk | Burp | ZAP | Gitleaks |
|---|---|---|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| F-01 | SQL injection in `/login` | 89 | A03 | Critical | ✅ | ✅ | ✅ | ✅ Code | ✅ | ✅ | |
| F-02 | OS command injection in `/ping` | 78 | A03 | Critical | ✅ | ✅ | ✅ | ✅ Code | ✅ | ✅ | |
| F-03 | Insecure deserialization (`pickle`) in `/prefs` | 502 | A08 | Critical | ✅ | ✅ | ✅ | ✅ Code | Manual | | |
| F-04 | Path traversal in `/file` | 22 | A01 | High | ✅ | ✅ | ✅ | ✅ Code | ✅ | ✅ | |
| F-05 | Reflected XSS in `/search` and login error | 79 | A03 | High | ✅ | ✅ | ✅ | | ✅ | ✅ | |
| F-06 | Hard-coded secret key / cloud key | 798 | A07 | High | ✅ | ✅ | ✅ | ✅ Code | | | ✅ |
| F-07 | Missing CSRF protection | 352 | A01 | Medium | | | ✅ | | ✅ | ✅ | |
| F-08 | IDOR: notes not scoped to owner | 639 | A01 | Medium | | | | | Manual | | |
| F-09 | Weak password hash (MD5) | 328 | A02 | Medium | ✅ | ✅ | ✅ | ✅ Code | | | |
| F-10 | Open redirect in `/redirect` | 601 | A01 | Medium | ✅ | ✅ | ✅ | ✅ Code | ✅ | ✅ | |
| F-11 | Cookie without HttpOnly / Secure / SameSite | 1004, 614 | A05 | Low | | | ✅ | | ✅ | ✅ | |
| F-12 | Missing security headers (CSP, XFO, nosniff) | 693 | A05 | Low | | | | | ✅ | ✅ | |
| F-13 | Flask debug mode enabled | 489 | A05 | High | ✅ | ✅ | ✅ | ✅ Code | | | |
| F-14 | Vulnerable dependencies (Flask, Werkzeug, Jinja2, requests, urllib3) | 1395 | A06 | High | | | ✅ SCA | ✅ OSS | | | |

> The ✅ marks are **expected** detections, based on each tool's documented rule coverage. After your first pipeline
> run, replace them with actual results from the Code scanning tab. Gaps between tools are the most interesting part
> to talk through in an interview.

**Key takeaway:** no single tool covers everything. SAST finds code-level injection sinks; SCA is the only layer that
finds vulnerable dependencies; DAST confirms exploitability and catches configuration issues (headers, cookies, CSRF);
the business-logic flaw (F-08, IDOR) needed **manual Burp testing**.

---

## Sample detailed finding

### F-01: SQL injection in `/login`

| | |
|---|---|
| **Severity** | Critical (CVSS 3.1: 9.8, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) |
| **CWE** | CWE-89 |
| **Location** | `app/vulnerable/app.py`, `login()`: the query is built by string concatenation |
| **Detected by** | Semgrep (`flask-sqli-string-concat`), CodeQL (`py/sql-injection`), Checkmarx SAST, Burp Scanner, ZAP rule 40018 |

**Evidence (Burp Repeater):** a tautology payload in `username` returns `302 Location: /notes` and sets a session
for `admin` without the correct password.

**Impact:** authentication bypass and full read/write access to the database.

**Remediation:** use a parameterized query and verify the password hash in application code
(see `app/secure/app.py` and `docs/remediation.md`).

**Verification:** re-run the pipeline with `target=secure`. Semgrep, CodeQL and Checkmarx report no CWE-89 results,
and the Burp Repeater request returns "Invalid credentials".

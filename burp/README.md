# Burp Suite testing

This repo uses Burp in two ways:

1. **Automated in CI**: [Dastardly](https://portswigger.net/burp/dastardly), PortSwigger's free CI scanner, runs on every
   push (`dast-burp-dastardly` job) and publishes findings as JUnit test results.
2. **Manual testing with Burp Suite Professional**: the playbook below is how I verify and extend what the
   scanners report.

> Only test `localhost` / the docker-compose lab. Never point these techniques at systems you are not authorized to test.

## Lab setup

```bash
docker compose up -d vulnerable secure   # :5000 vulnerable, :5001 secure
```

Burp > Proxy > Open browser > browse `http://127.0.0.1:5000`.
Set **Target > Scope** to `http://127.0.0.1:5000` and enable "Show only in-scope items".

## Manual test playbook

| # | Area | Burp tool | Steps | Expected on vulnerable app | Expected on secure app |
|---|---|---|---|---|---|
| 1 | Auth: SQLi | Repeater | Send `POST /login` and set `username` to a classic tautology payload | Logged in as admin without the password | "Invalid credentials" |
| 2 | Reflected XSS | Repeater / Scanner | `GET /search?q=<script>alert(1)</script>` | Script executes | Encoded output + CSP header |
| 3 | Login error XSS | Repeater | Inject markup into `username` on a failed login | Reflected unescaped | Generic error, no reflection |
| 4 | Command injection | Repeater | `GET /ping?host=127.0.0.1;id` | `id` output returned | `400 host must be an IP address` |
| 5 | Path traversal | Intruder (Sniper, traversal wordlist) | Fuzz `name` on `/file` | `/etc/passwd` readable | `404` for every payload |
| 6 | Deserialization | Repeater + Decoder | Base64 a benign pickled dict into `POST /prefs data=` | Object deserialized (RCE-capable sink) | JSON-only parsing |
| 7 | CSRF | Engagement tools > Generate CSRF PoC | On `POST /notes` | PoC creates a note | `400 CSRF token missing` |
| 8 | IDOR | Repeater (two sessions) | Log in as two users, compare `/notes` | Every user's notes visible | Only own notes |
| 9 | Open redirect | Repeater | `GET /redirect?next=https://example.org` | 302 to external host | Redirect to `/` |
| 10 | Session / cookies | Proxy history + Inspector | Inspect `Set-Cookie` | No `HttpOnly`/`Secure`/`SameSite` | All flags present |
| 11 | Security headers | Scanner passive | Any response | CSP, XFO, nosniff missing | Present |
| 12 | Session token quality | Sequencer | Capture `session` tokens | Hard-coded signing key = forgeable | Random key from env |

## Burp Suite DAST (Enterprise) option

If you have Burp Suite DAST (formerly Enterprise), replace the Dastardly step with the CI-driven scan:

```yaml
- name: Burp Suite DAST CI scan
  run: |
    docker run --rm --network host \
      -e BURP_ENTERPRISE_SERVER_URL=${{ secrets.BURP_URL }} \
      -e BURP_ENTERPRISE_API_KEY=${{ secrets.BURP_API_KEY }} \
      -v "$PWD/burp/burp-ci-config.yml:/burp-config.yml" \
      public.ecr.aws/portswigger/enterprise-scan-container:latest
```

`burp-ci-config.yml` holds the target URL, scan configuration, and the severity threshold that fails the build.
Check PortSwigger's current documentation for the exact image name and variables for your Burp version.

## Reporting

Export with **Target > Site map > right-click > Issues > Report issues** (HTML). Every manual finding is written up
in `docs/findings-report.md` using the same format as scanner findings: CWE, severity, request/response evidence, fix.

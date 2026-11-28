# Checkmarx One setup

The pipeline job `sast-checkmarx` uses the official
[`checkmarx/ast-github-action`](https://github.com/Checkmarx/ast-github-action) and runs three engines in one scan:

| Engine | What it covers in this repo |
|---|---|
| **SAST** | Data-flow findings in `app/**/app.py` (SQLi, command injection, XSS, path traversal, deserialization) |
| **SCA** | Vulnerable pins in `app/vulnerable/requirements.txt` |
| **IaC (KICS)** | `Dockerfile`, `docker-compose.yml`, workflow YAML |

## Repository secrets

| Secret | Example |
|---|---|
| `CX_BASE_URI` | `https://us.ast.checkmarx.net` (your region) |
| `CX_TENANT` | your tenant name |
| `CX_CLIENT_ID` / `CX_CLIENT_SECRET` | OAuth client created in Checkmarx One > Identity and Access Management |

No Checkmarx licence? The job prints a notice and skips, and the rest of the pipeline still runs.
You can still run **KICS** (Checkmarx's open-source IaC scanner) locally:

```bash
docker run -t -v "$PWD":/path checkmarx/kics scan -p /path -o /path/reports --report-formats html,sarif
```

## Gating

`--threshold "sast-high=1;sca-high=1"` fails the scan when any High finding exists. For the
intentionally vulnerable app the step is `continue-on-error` so the demo still completes. Run the
workflow with `target=secure` to watch the gate pass.

## Triage workflow I follow

1. Group results by **query and sink**, not by file.
2. Validate the source-to-sink path in the Checkmarx result viewer.
3. Mark false positives as *Not Exploitable* with a written justification (sanitizer, framework guard, dead code).
4. Raise confirmed findings as issues with CWE, severity, affected line, and fix guidance (see `docs/remediation.md`).

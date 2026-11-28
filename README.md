# AppSec DevSecOps Pipeline: SAST · SCA · DAST with Checkmarx, Snyk & Burp Suite

![DevSecOps Pipeline](https://github.com/mail2ramya17/appsec-devsecops-pipeline/actions/workflows/devsecops-pipeline.yml/badge.svg)
![CodeQL](https://github.com/mail2ramya17/appsec-devsecops-pipeline/actions/workflows/codeql.yml/badge.svg)
![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%202021-blue)
![License](https://img.shields.io/badge/license-MIT-green)

An end-to-end **application security pipeline** that shifts security left on every commit. It runs a deliberately
vulnerable Flask app and its remediated twin through **secrets scanning, SAST, SCA, container scanning, and DAST**.
The results are mapped to CWE / OWASP Top 10 and published in GitHub code scanning.

> ⚠️ `app/vulnerable` is intentionally insecure, **for training and scanner demonstration only**. It binds to
> `127.0.0.1` by default. Never deploy it to a public host.

## Pipeline

```mermaid
flowchart LR
    A[Push / PR] --> B[Gitleaks<br/>secrets]
    A --> C[Semgrep<br/>SAST]
    A --> D[CodeQL<br/>SAST]
    A --> E[Checkmarx One<br/>SAST · SCA · IaC]
    A --> F[Snyk<br/>SCA · Code]
    C --> G[Docker build<br/>+ Trivy]
    G --> H[Burp Dastardly<br/>DAST]
    G --> I[OWASP ZAP<br/>DAST]
    B & D & E & F & H & I --> J{Security gate}
    J --> K[GitHub Code Scanning<br/>SARIF + summary]
```

| Stage | Tool | What it finds | Output |
|---|---|---|---|
| Secrets | **Gitleaks** | Committed keys and tokens | Job log |
| SAST | **Semgrep** (OWASP rules + [custom rules](semgrep/custom-rules.yml)) | Injection sinks, weak crypto, unsafe deserialization | SARIF → Code scanning |
| SAST | **CodeQL** (security-extended) | Taint-tracked data-flow vulnerabilities | Code scanning |
| SAST + SCA + IaC | **Checkmarx One** | Data-flow SAST, vulnerable packages, Dockerfile/IaC misconfigurations (KICS) | SARIF + Checkmarx portal |
| SCA + SAST | **Snyk** Open Source + Snyk Code | CVEs in dependencies, code issues | SARIF → Code scanning |
| Container | **Trivy** | OS and library CVEs in the image | SARIF → Code scanning |
| DAST | **Burp Suite** ([Dastardly](https://portswigger.net/burp/dastardly)) + manual Burp Pro | XSS, SQLi, headers, cookies, CSRF, plus logic flaws by hand | JUnit + artifact |
| DAST | **OWASP ZAP** full scan | Runtime vulnerabilities, with a [custom rule policy](zap/rules.tsv) | HTML/JSON artifact |

## Results

The **[findings report](docs/findings-report.md)** maps all 14 planted vulnerabilities to CWE and OWASP, and shows
which tool catches each one. The main lesson: **no single scanner is enough**. SCA alone finds the vulnerable
dependencies, DAST alone confirms runtime config issues, and the IDOR bug needed manual Burp testing.

| | Vulnerable app | Secure app |
|---|---|---|
| Critical / High findings | 9 | 0 (target) |
| Gate | ❌ fails | ✅ passes |

## Repo layout

```
app/vulnerable/        Flask app with 14 planted flaws (CWE-tagged in comments)
app/secure/            Remediated version, every fix references its CWE
.github/workflows/     devsecops-pipeline.yml, codeql.yml
semgrep/               Custom Semgrep rules
checkmarx/             Checkmarx One setup + triage process
burp/                  Burp Suite manual test playbook + Burp DAST CI config
zap/                   ZAP rule policy (WARN/FAIL per alert)
docs/                  Findings report, remediation guide, STRIDE threat model
Dockerfile             One image, build-arg APP=vulnerable|secure; non-root user
docker-compose.yml     Local lab (vulnerable :5000, secure :5001, ZAP profile)
```

## Run it

### In GitHub Actions
1. Fork or clone this repo.
2. Add secrets (optional; jobs without them skip cleanly): `SNYK_TOKEN`, `CX_BASE_URI`, `CX_TENANT`, `CX_CLIENT_ID`, `CX_CLIENT_SECRET`.
3. **Actions → DevSecOps Pipeline → Run workflow**, choosing `vulnerable` or `secure`.
4. Review **Security → Code scanning** and the workflow summary.

### Locally
```bash
docker compose up -d vulnerable secure          # http://127.0.0.1:5000 and :5001
docker compose --profile scan run --rm zap      # ZAP baseline -> ./reports
make semgrep                                     # SAST
make snyk                                        # SCA (needs `snyk auth`)
make kics                                        # Checkmarx KICS IaC scan
```
Then follow the [Burp Suite playbook](burp/README.md) for manual testing.

## Skills demonstrated
- Shift-left DevSecOps pipeline design with fail-safe secret handling and a security gate
- SAST tuning: writing custom Semgrep rules, CodeQL query suites, Checkmarx thresholds and triage
- SCA and supply chain: Snyk, Checkmarx SCA, Trivy, Dependabot
- DAST: Burp Suite (Dastardly + manual Pro testing), OWASP ZAP with a rule policy
- Secure coding fixes for OWASP Top 10 / CWE Top 25 in Python/Flask
- Threat modeling (STRIDE) and professional findings reporting (CVSS, evidence, remediation, verification)

## Author
**Ramya Kanderi**, Application Security & DevSecOps Engineer
[LinkedIn](https://linkedin.com/in/ramya-kanderi) · [GitHub](https://github.com/mail2ramya17)

## License
MIT. See [LICENSE](LICENSE).

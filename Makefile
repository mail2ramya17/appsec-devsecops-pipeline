.PHONY: up down semgrep snyk kics zap gitleaks

up:        ; docker compose up -d --build vulnerable secure
down:      ; docker compose down
semgrep:   ; docker run --rm -v "$$PWD:/src" semgrep/semgrep semgrep scan --config p/owasp-top-ten --config /src/semgrep/custom-rules.yml /src/app
snyk:      ; snyk test --file=app/vulnerable/requirements.txt --package-manager=pip --command=python3; snyk code test app
kics:      ; docker run --rm -v "$$PWD:/path" checkmarx/kics scan -p /path -o /path/reports --report-formats html,sarif
zap:       ; docker compose --profile scan run --rm zap
gitleaks:  ; docker run --rm -v "$$PWD:/repo" zricethezav/gitleaks detect -s /repo -v

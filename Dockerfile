# codecheck web UI + API, with the allow-listed scanner tools (nmap, dnsrecon, trufflehog, semgrep, bandit, gitleaks) installed.
# Build is multi-arch friendly (amd64 + arm64): everything comes from Debian packages or a multi-arch image.
FROM trufflesecurity/trufflehog:latest AS trufflehog

FROM zricethezav/gitleaks:latest AS gitleaks

FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap dnsrecon ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=trufflehog /usr/bin/trufflehog /usr/local/bin/trufflehog
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
# Semgrep and Bandit are Python tools. Installed in the image so nothing is downloaded at scan time except
# Semgrep's community rules (metrics are off).
RUN pip install --no-cache-dir semgrep bandit

WORKDIR /app
COPY pyproject.toml README.md ./
COPY codecheck ./codecheck
RUN pip install --no-cache-dir .

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && useradd --create-home --uid 10001 codecheck
USER codecheck

ENV PYTHONUNBUFFERED=1 \
    CODECHECK_PORT=8765
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:%s/' % os.environ.get('CODECHECK_PORT','8765'), timeout=4)"

ENTRYPOINT ["docker-entrypoint.sh"]

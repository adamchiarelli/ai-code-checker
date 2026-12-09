#!/bin/sh
# Starts the codecheck web server inside the container.
# Listening on 0.0.0.0 requires a token, so one is generated (and printed) if CODECHECK_TOKEN is not set.
set -eu

if [ -z "${CODECHECK_TOKEN:-}" ]; then
  CODECHECK_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"
  export CODECHECK_TOKEN
  echo "No CODECHECK_TOKEN set. Generated one for this run: ${CODECHECK_TOKEN}"
fi

# The root filesystem is read-only; tools such as Semgrep need a writable HOME for caches.
export HOME=/tmp/home
mkdir -p "$HOME"

# host.docker.internal lets you scan dev servers running on your own machine (Docker Desktop provides it).
# Extra args (for example --allow-path or --no-allow-private) can be appended to the container command.
exec python -m codecheck --serve --host 0.0.0.0 --port "${CODECHECK_PORT:-8765}" --no-browser \
  --allow-host host.docker.internal "$@"

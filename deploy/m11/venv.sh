#!/bin/sh
# Explicit destination only. Never uses a default product home or Docker socket.
set -eu
case "${1:-}" in
  install)
    test "$#" = 4
    python3.13 -m venv "$2"
    "$2/bin/python" -m pip install --require-hashes -r "$3/locks/m0/sdk.txt" -r "$3/locks/m4/websockets.txt"
    "$2/bin/python" -m pip install --no-deps "$4"
    (cd "$3/deploy/m3-issuer" && npm ci --omit=dev --ignore-scripts)
    ;;
  serve)
    test "$#" = 4
    exec "$2/bin/python" -B "$3/deploy/m11/stack.py" serve --data "$4"
    ;;
  *) echo 'usage: venv.sh install VENV SOURCE WHEEL | serve VENV SOURCE PRIVATE_DATA' >&2; exit 2;;
esac

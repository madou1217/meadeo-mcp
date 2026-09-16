#!/usr/bin/env bash
# Owner-run AWS backup. Includes private server data; excludes Cloudflare credentials.
set -euo pipefail
umask 077
APP=/opt/nexusdock
CONTAINER=nexus-aws-nexusdock-1
[[ -d "$APP/nexus-data" && -f "$APP/compose.yaml" ]] || { echo 'Expected deployment not found'; exit 1; }
command -v docker >/dev/null
mkdir -p "$APP/backups"
chmod 0700 "$APP/backups"
was_running=$(docker inspect --format '{{.State.Running}}' "$CONTAINER")
resume() {
  if [[ "$was_running" == true ]]; then
    docker start "$CONTAINER" >/dev/null || echo 'WARNING: restart failed; administrator action required' >&2
  fi
}
trap resume EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ "$was_running" == true ]]; then docker stop --time 20 "$CONTAINER" >/dev/null; fi
out="$APP/backups/nexus-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
[[ ! -e "$out" && ! -e "$out.tmp" ]] || { echo 'Backup name collision'; exit 1; }
tar -C "$APP" -czf "$out.tmp" compose.yaml .env credentials nexus-data recall
chmod 0600 "$out.tmp"
mv "$out.tmp" "$out"
sha256sum "$out" > "$out.sha256"
echo "Backup created: $out"
echo 'Keep the archive and checksum private; encrypt off-host copies.'

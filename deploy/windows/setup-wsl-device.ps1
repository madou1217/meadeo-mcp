# Meadeo device agent on Windows via WSL2 (one-click installer)
# Run from an elevated or normal PowerShell prompt on the Windows machine:
#   powershell -ExecutionPolicy Bypass -File .\deploy\windows\setup-wsl-device.ps1 -PairingFile C:\path\to\pairing.json
# The pairing file is created by a Meadeo administrator for the target member.
param(
  [string]$Distro = 'Ubuntu-22.04',
  [string]$WslUser = 'ubuntu',
  [string]$Workspace = '/home/ubuntu/MeadeoWorkspace',
  [string]$WheelUrl = 'https://mcp.meadeo.com/downloads/meadeo_mcp-0.2.0a5-py3-none-any.whl',
  [string]$PairingFile = ''
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

function ConvertTo-WslPath([string]$WindowsPath) {
  $full = (Resolve-Path -LiteralPath $WindowsPath).Path
  if ($full -notmatch '^([A-Za-z]):\\(.*)$') { throw "Unsupported path: $full" }
  return "/mnt/$($Matches[1].ToLowerInvariant())/$($Matches[2].Replace('\','/'))"
}

$tmp = Join-Path $env:TEMP ('meadeo-setup-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$bashPath = Join-Path $tmp 'install.sh'
$pairWsl = ''
try {
  $pairWsl = ''
  if ($PairingFile) {
    $pairLocal = Join-Path $tmp 'pairing.json'
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $PairingFile).Path -Destination $pairLocal -Force
    $pairWsl = ConvertTo-WslPath $pairLocal
  }
  $bash = @'
set -euo pipefail
umask 077
export PATH="$HOME/.local/bin:$PATH"
WHEEL_URL="$1"
WORKSPACE="$2"
PAIR_SRC="${3:-}"
BASE="$HOME/.local/share/meadeo-device"
[ -d /run/systemd/system ] || { echo "WSL systemd is required. Enable [boot] systemd=true in /etc/wsl.conf and restart WSL." >&2; exit 1; }
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh >/dev/null
fi
uv python install 3.13 >/dev/null
mkdir -p "$BASE/logs" "$BASE/role/agent" "$BASE/handoff"
chmod 700 "$BASE" "$BASE/logs" "$BASE/role" "$BASE/role/agent" "$BASE/handoff"
if [ ! -x "$BASE/venv/bin/python" ]; then
  uv venv --python 3.13 "$BASE/venv" >/dev/null
fi
WHEEL_FILE="$BASE/${WHEEL_URL##*/}"
curl -fsSL "$WHEEL_URL" -o "$WHEEL_FILE"
uv pip install --python "$BASE/venv/bin/python" "$WHEEL_FILE" >/dev/null
rm -f "$WHEEL_FILE"
if [ ! -f "$BASE/role/agent/agent-v1.json" ]; then
  if [ -z "$PAIR_SRC" ]; then
    echo "NEED_PAIRING: pass -PairingFile with a pairing JSON created by a Meadeo administrator." >&2
    exit 3
  fi
  cp "$PAIR_SRC" "$BASE/handoff/pairing"
  chmod 600 "$BASE/handoff/pairing"
  "$BASE/venv/bin/python" -B -m meadeo_mcp --home "$BASE/role/agent" agent pair --url https://mcp.meadeo.com --pairing-file "$BASE/handoff/pairing"
  rm -f "$BASE/handoff/pairing"
fi
mkdir -p "$WORKSPACE"
chmod 700 "$WORKSPACE"
cat > "$BASE/com.meadeo.device.agent.service" <<UNIT
[Unit]
Description=Meadeo device agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$USER
Group=$USER
WorkingDirectory=$BASE
Environment=HOME=$HOME
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=$BASE/venv/bin/python -B -m meadeo_mcp --home $BASE/role/agent agent run
Restart=always
RestartSec=5
NoNewPrivileges=true
StandardOutput=null
StandardError=append:$BASE/logs/agent.log

[Install]
WantedBy=multi-user.target
UNIT
touch "$BASE/logs/agent.log"
chmod 600 "$BASE/logs/agent.log"
sudo cp "$BASE/com.meadeo.device.agent.service" /etc/systemd/system/com.meadeo.device.agent.service
rm -f "$BASE/com.meadeo.device.agent.service"
sudo systemctl daemon-reload
sudo systemctl enable --now com.meadeo.device.agent
sudo systemctl restart com.meadeo.device.agent
sleep 2
systemctl is-active --quiet com.meadeo.device.agent
"$BASE/venv/bin/python" - "$BASE/role/agent/agent-v1.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("DEVICE_ID=" + d["deviceId"])
print("ORIGIN=" + d["origin"])
PY
'@
  $bashLf = $bash.Replace("`r`n", "`n")
  [System.IO.File]::WriteAllText($bashPath, $bashLf, (New-Object System.Text.UTF8Encoding($false)))
  $wslScript = ConvertTo-WslPath $bashPath
  & wsl.exe -d $Distro -u $WslUser -e bash $wslScript $WheelUrl $Workspace $pairWsl
  if ($LASTEXITCODE -ne 0) { throw "WSL setup failed with exit code $LASTEXITCODE" }

  $taskName = 'MeadeoDeviceAgent'
  $inner = 'sudo systemctl start com.meadeo.device.agent; exec sleep infinity'
  $arg = "-d $Distro -u $WslUser -e /bin/bash -lc `"$inner`""
  $action = New-ScheduledTaskAction -Execute 'wsl.exe' -Argument $arg
  $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
  Start-ScheduledTask -TaskName $taskName
  Write-Host "Windows scheduled task '$taskName' installed (starts WSL and the agent at logon)."
  Write-Host "Workspace path: $Workspace"
}
finally {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

param(
  [string]$PairingFile = '',
  [string]$Workspace = (Join-Path $env:USERPROFILE 'MeadeoWorkspace'),
  [string]$InstallDir = (Join-Path $env:USERPROFILE '.local\share\meadeo-device'),
  [string]$WheelUrl = 'https://mcp.meadeo.com/downloads/meadeo_mcp-0.2.0a5-py3-none-any.whl',
  [string]$Origin = 'https://mcp.meadeo.com',
  [string]$TaskName = 'MeadeoDeviceAgentNative',
  [switch]$NoStart
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Fail([string]$Message) { Write-Error $Message; exit 1 }

Write-Host '[1/6] Preparing directories'
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'logs') | Out-Null
New-Item -ItemType Directory -Force -Path $Workspace | Out-Null
$agentHome = Join-Path $InstallDir 'agent'
$venvDir = Join-Path $InstallDir 'venv'
$venvPython = Join-Path $venvDir 'Scripts\python.exe'

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
$userFull = $identity.Name
$grantUser = '*' + $sid + ':(OI)(CI)F'
try {
  & icacls $InstallDir /inheritance:r /grant:r $grantUser '*S-1-5-18:(OI)(CI)F' | Out-Null
} catch {
  Write-Warning "Could not tighten directory ACL automatically: $($_.Exception.Message)"
}

$uvExe = $null
$uvCommand = Get-Command uv -ErrorAction SilentlyContinue
if ($uvCommand) { $uvExe = $uvCommand.Source }
if (-not $uvExe) {
  $candidate = Join-Path $env:USERPROFILE '.local\bin\uv.exe'
  if (Test-Path $candidate) { $uvExe = $candidate }
}

Write-Host '[2/6] Creating Python 3.13 virtual environment'
if (-not (Test-Path $venvPython)) {
  if ($uvExe) {
    & $uvExe venv --python 3.13 $venvDir
  } else {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if (-not $py) { Fail 'Python 3.13 or uv is required. Install uv from https://docs.astral.sh/uv/ or Python 3.13.' }
    & py -3.13 -m venv $venvDir
  }
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $venvPython)) { Fail 'Failed to create Python virtual environment' }
}

Write-Host '[3/6] Installing meadeo-mcp package'
$wheelArg = $WheelUrl
if (Test-Path $WheelUrl) {
  $wheelArg = (Resolve-Path $WheelUrl).Path
} elseif ($WheelUrl -match '^https?://') {
  $wheelName = [IO.Path]::GetFileName(([Uri]$WheelUrl).AbsolutePath)
  if (-not $wheelName) { $wheelName = 'meadeo_mcp.whl' }
  $download = Join-Path $env:TEMP $wheelName
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing -Uri $WheelUrl -OutFile $download
  $wheelArg = $download
}
if ($uvExe) {
  & $uvExe pip install --python $venvPython --reinstall $wheelArg
} else {
  & $venvPython -m pip install --disable-pip-version-check --upgrade $wheelArg
}
if ($LASTEXITCODE -ne 0) { Fail 'Failed to install meadeo-mcp' }

$meadeo = Join-Path $venvDir 'Scripts\meadeo-mcp.exe'
if (-not (Test-Path $meadeo)) { Fail 'The installed package did not create meadeo-mcp.exe' }

Write-Host '[4/6] Pairing device (if needed)'
$statusRaw = & $meadeo --home $agentHome agent status
$status = $null
try { $status = ($statusRaw | Out-String) | ConvertFrom-Json } catch {}
if (-not $status -or -not $status.paired) {
  if (-not $PairingFile -or -not (Test-Path $PairingFile)) {
    Fail 'A one-time pairing file is required for first-time pairing (-PairingFile C:\path\pairing.json)'
  }
  $pairRaw = & $meadeo --home $agentHome agent pair --url $Origin --pairing-file $PairingFile
  if ($LASTEXITCODE -ne 0) { Fail 'Device pairing failed' }
  Write-Host $pairRaw
  Remove-Item -Force $PairingFile -ErrorAction SilentlyContinue
  $status = ((& $meadeo --home $agentHome agent status) | Out-String) | ConvertFrom-Json
}
Write-Host ("DEVICE_ID=" + $status.deviceId)

Write-Host '[5/6] Creating runtime launcher and scheduled task'
$logPath = Join-Path $InstallDir 'logs\agent.log'
$runner = Join-Path $InstallDir 'run-agent.ps1'
$runnerTemplate = @'
$ErrorActionPreference = 'Continue'
$env:PYTHONUTF8 = '1'
& 'VENV_PYTHON' -m meadeo_mcp --home 'AGENT_HOME' agent run *>> 'LOG_PATH'
exit $LASTEXITCODE
'@
$runnerBody = $runnerTemplate.Replace('VENV_PYTHON', $venvPython).Replace('AGENT_HOME', $agentHome).Replace('LOG_PATH', $logPath)
[IO.File]::WriteAllText($runner, $runnerBody, [Text.UTF8Encoding]::new($true))
$vbs = Join-Path $InstallDir 'run-agent.vbs'
$vbsTemplate = @'
Set sh = CreateObject("WScript.Shell")
sh.Run "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File ""RUNNER_PATH""", 0, True
'@
$vbsBody = $vbsTemplate.Replace('RUNNER_PATH', $runner)
[IO.File]::WriteAllText($vbs, $vbsBody, [Text.Encoding]::Unicode)

try {
  $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($existing) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  }
  $agentPattern = '*' + $agentHome + '*agent run*'
  Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like $agentPattern } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
  }
  Start-Sleep -Seconds 1
  $argument = '//B //NoLogo "' + $vbs + '"'
  $action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument $argument -WorkingDirectory $InstallDir
  $trigger = New-ScheduledTaskTrigger -AtLogOn -User $userFull
  $principal = New-ScheduledTaskPrincipal -UserId $userFull -LogonType Interactive -RunLevel Limited
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -Hidden -StartWhenAvailable
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
} catch {
  Fail "Failed to register scheduled task: $($_.Exception.Message)"
}

Write-Host '[6/6] Starting agent task'
if (-not $NoStart) {
  Start-ScheduledTask -TaskName $TaskName
  Start-Sleep -Seconds 3
  Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State | Format-List
}
Write-Host ("INSTALLED=1 DEVICE_ID=" + $status.deviceId + " AGENT_HOME=" + $agentHome + " LOG=" + $logPath)

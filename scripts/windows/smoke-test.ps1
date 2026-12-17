$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TempDir = Join-Path $env:TEMP ("sightline-smoke-" + [guid]::NewGuid().ToString('N'))
$Stdout = $null
$Stderr = $null
$Proc = $null
$OldPort = $env:PORT
$OldDataDir = $env:SIGHTLINE_DATA_DIR
$ExitCode = 0

try {
  Set-Location $Root

  if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
    throw 'npm.cmd was not found on PATH. Install Node.js 24 or newer from https://nodejs.org/en/download.'
  }
  if (-not (Test-Path (Join-Path $Root 'dist\index.html'))) {
    throw 'The UI build is missing. Run npm install and npm run build first.'
  }

  $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
  $listener.Stop()

  New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
  $env:PORT = [string]$port
  $env:SIGHTLINE_DATA_DIR = $TempDir
  $Stdout = Join-Path $TempDir 'app.log'
  $Stderr = Join-Path $TempDir 'app-error.log'
  $Proc = Start-Process -FilePath $env:ComSpec -ArgumentList @('/d', '/c', 'npm start') -WorkingDirectory $Root -WindowStyle Hidden -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr -PassThru
  $env:PORT = $OldPort
  $env:SIGHTLINE_DATA_DIR = $OldDataDir

  $baseUrl = "http://127.0.0.1:$port"
  $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
  $ready = $null
  for ($attempt = 0; $attempt -lt 60; $attempt++) {
    if ($Proc.HasExited) {
      throw "npm start exited with code $($Proc.ExitCode)."
    }
    try {
      $ready = Invoke-RestMethod -Uri "$baseUrl/api/auth/status" -TimeoutSec 2
      break
    } catch {
      Start-Sleep -Milliseconds 500
    }
  }
  if (-not $ready) {
    throw 'npm start did not answer /api/auth/status within 30 seconds.'
  }
  if (-not $ready.needsSetup) {
    throw 'Expected a new database to need first-run setup.'
  }
  $publicHealth = Invoke-RestMethod -Uri "$baseUrl/api/health" -TimeoutSec 5
  if (-not $publicHealth.ok -or $null -ne $publicHealth.counts) {
    throw 'Public /api/health must return a small heartbeat without sign-in.'
  }
  $setupBody = @{
    username = 'smoke-admin@example.com'
    displayName = 'Smoke Test Admin'
    password = 'SmokeTestPass123!'
  } | ConvertTo-Json
  $null = Invoke-RestMethod -Uri "$baseUrl/api/auth/setup" -Method Post -ContentType 'application/json' -Body $setupBody -WebSession $session -TimeoutSec 5
  $health = Invoke-RestMethod -Uri "$baseUrl/api/health" -WebSession $session -TimeoutSec 5
  Write-Host 'OK: npm start is serving, first-run setup works and /api/health answers without sign-in.'

  $creds = Invoke-RestMethod -Uri "$baseUrl/api/credentials" -WebSession $session -TimeoutSec 5
  $wmi = $creds.runtime.wmi
  if ($wmi.backend -ne 'windows') {
    throw "WMI transport check failed: backend is '$($wmi.backend)'. $($wmi.note)"
  }
  $healthWmi = $health.protocolHealth | Where-Object { $_.key -eq 'wmi' }
  if (-not $healthWmi) {
    throw 'WMI protocol health is missing from /api/health.'
  }
  if ($healthWmi.status -ne 'operational' -and $healthWmi.detail -notmatch 'transport ready') {
    throw "WMI health check failed: $($healthWmi.detail)"
  }
  Write-Host "OK: WMI transport detected ($($wmi.backend), $($wmi.command))."
  Write-Host "    Health: $($healthWmi.status) - $($healthWmi.detail)"

  $os = Get-CimInstance -ClassName Win32_OperatingSystem
  if (-not $os -or -not $os.Caption) {
    throw 'The local WMI query did not return Win32_OperatingSystem.'
  }
  Write-Host "OK: WMI query returned $($os.Caption) $($os.Version) on $($os.CSName)."

  $updaterSmoke = Join-Path $PSScriptRoot 'smoke-test-updater.ps1'
  if (-not (Test-Path $updaterSmoke)) {
    throw "Updater smoke test not found at $updaterSmoke."
  }
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $updaterSmoke
  if ($LASTEXITCODE -ne 0) {
    throw 'The updater reload smoke test failed.'
  }
  Write-Host 'Smoke test passed.'
} catch {
  $ExitCode = 1
  Write-Host "FAIL: $($_.Exception.Message)" -ForegroundColor Red
  if ($Stdout -and (Test-Path $Stdout)) {
    Write-Host '--- app log (last 10 lines) ---'
    Get-Content -Path $Stdout -Tail 10
  }
  if ($Stderr -and (Test-Path $Stderr)) {
    $errLines = Get-Content -Path $Stderr -Tail 10
    if ($errLines) {
      Write-Host '--- app error log (last 10 lines) ---'
      $errLines
    }
  }
} finally {
  if ($Proc -and -not $Proc.HasExited) {
    & taskkill.exe /PID $Proc.Id /T /F 2>$null | Out-Null
    Start-Sleep -Milliseconds 500
  }
  $env:PORT = $OldPort
  $env:SIGHTLINE_DATA_DIR = $OldDataDir
  if (Test-Path $TempDir) {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

exit $ExitCode

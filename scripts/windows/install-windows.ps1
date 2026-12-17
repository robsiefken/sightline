#Requires -Version 5.1
[CmdletBinding()]
param(
  [string]$InstallDir = (Join-Path $env:USERPROFILE 'Sightline'),
  [string]$RepoUrl = 'https://github.com/robsiefken/sightline.git',
  [int]$Port = 3000,
  [string]$TaskName = 'SightlineAutoUpdate'
)

$ErrorActionPreference = 'Stop'

function Fail {
  param([string]$Message)
  Write-Host $Message -ForegroundColor Red
  exit 1
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Fail 'Open PowerShell as Administrator, then run this script again.'
}

foreach ($name in @('git', 'node', 'npm.cmd')) {
  if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
    if ($name -eq 'git') { Fail 'Git is not installed. Install Git for Windows, then run this script again.' }
    Fail 'Node.js is not installed. Install Node.js 24 or newer from https://nodejs.org/en/download, then run this script again.'
  }
}

$nodeVersion = (& node -v).Trim()
$nodeMajor = [int]($nodeVersion.TrimStart('v').Split('.')[0])
if ($nodeMajor -lt 24) {
  Fail "Node.js 24 or newer is required. Found $nodeVersion. Download it from https://nodejs.org/en/download."
}

if (Test-Path $InstallDir) {
  if (-not (Test-Path (Join-Path $InstallDir '.git'))) {
    Fail "The folder $InstallDir exists and is not a Git clone. Pick another folder with -InstallDir or remove it."
  }
  Write-Host "Using existing checkout at $InstallDir."
} else {
  Write-Host "Cloning $RepoUrl to $InstallDir..."
  & git clone $RepoUrl $InstallDir
  if ($LASTEXITCODE -ne 0) {
    Fail 'git clone failed. Check your network connection and access to GitHub, then try again.'
  }
}

$updater = Join-Path $InstallDir 'scripts\windows\auto-update.ps1'
if (-not (Test-Path $updater)) {
  Fail "Updater script not found at $updater."
}

$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$updater`" -Port $Port"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask -and $existingTask.State -eq 'Running') {
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 1
}

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Updates Sightline from GitHub and keeps it running.' -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host 'Installed. Building and starting Sightline. This can take a minute...'
$statusUrl = "http://127.0.0.1:$Port/api/auth/status"
$ready = $false
for ($attempt = 0; $attempt -lt 120; $attempt++) {
  Start-Sleep -Seconds 1
  try {
    $response = Invoke-WebRequest -Uri $statusUrl -UseBasicParsing -TimeoutSec 2
    if ($response.StatusCode -eq 200) {
      $ready = $true
      break
    }
  } catch {
  }
}

$logDir = Join-Path $InstallDir 'logs'
if ($ready) {
  Write-Host "Sightline is running at http://localhost:$Port."
  Write-Host "Updates check GitHub every 5 minutes. Logs are in $logDir."
} else {
  Write-Host "Sightline did not answer yet. Check $(Join-Path $logDir 'updater.log') and $(Join-Path $logDir 'build.log')." -ForegroundColor Yellow
  if (Test-Path (Join-Path $logDir 'updater.log')) {
    Write-Host '--- updater.log ---'
    Get-Content (Join-Path $logDir 'updater.log') -Tail 20
  }
  exit 1
}

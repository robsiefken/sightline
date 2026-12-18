$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TempDir = Join-Path $env:TEMP ("sightline-asset-edit-smoke-" + [guid]::NewGuid().ToString('N'))
$Stdout = $null
$Stderr = $null
$Proc = $null
$OldPort = $env:PORT
$OldDataDir = $env:SIGHTLINE_DATA_DIR
$ExitCode = 0

function Wait-DemoScan {
  param([string]$BaseUrl, $Session, [string]$Target, [string]$Name)
  $scanBody = @{
    name = $Name
    target = $Target
    mode = 'demo'
    profile = 'quick'
    protocols = @('snmp')
  } | ConvertTo-Json -Depth 4
  $created = Invoke-RestMethod -Uri "$BaseUrl/api/scans" -Method Post -ContentType 'application/json' -Body $scanBody -WebSession $Session -TimeoutSec 10
  $scanId = $created.scan.id
  $finished = $null
  for ($attempt = 0; $attempt -lt 100; $attempt++) {
    $state = Invoke-RestMethod -Uri "$BaseUrl/api/scans/$scanId" -WebSession $Session -TimeoutSec 5
    if ($state.status -eq 'completed' -or $state.status -eq 'failed') {
      $finished = $state
      break
    }
    Start-Sleep -Milliseconds 150
  }
  if (-not $finished) {
    throw "Demo scan '$Name' did not finish within 15 seconds."
  }
  if ($finished.status -ne 'completed') {
    throw "Demo scan '$Name' failed: $($finished.error)"
  }
}

function Get-ServiceKeys {
  param($Ports)
  return @($Ports | ForEach-Object { "$($_.protocol)/$($_.port)/$($_.service)" } | Sort-Object)
}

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
  $setupBody = @{
    username = 'asset-edit-admin@example.com'
    displayName = 'Asset Edit Smoke Admin'
    password = 'SmokeTestPass123!'
  } | ConvertTo-Json
  $null = Invoke-RestMethod -Uri "$baseUrl/api/auth/setup" -Method Post -ContentType 'application/json' -Body $setupBody -WebSession $session -TimeoutSec 10

  $target = '10.250.77.6'
  Wait-DemoScan -BaseUrl $baseUrl -Session $session -Target $target -Name 'Asset edit smoke seed'
  $inventory = Invoke-RestMethod -Uri "$baseUrl/api/assets?search=$target&pageSize=50" -WebSession $session -TimeoutSec 10
  $asset = @($inventory.items | Where-Object { $_.ip -eq $target }) | Select-Object -First 1
  if (-not $asset) {
    throw "The seed demo scan did not create an asset for $target."
  }
  $assetId = $asset.id
  Write-Host "OK: seed scan created asset $($asset.hostname) for $target."

  $manualPorts = @(
    @{ port = 8443; protocol = 'tcp'; service = 'manual-https'; product = 'Smoke test service'; exposed = $true },
    @{ port = 5353; protocol = 'udp'; service = 'manual-mdns' }
  )
  $editBody = @{
    hostname = 'laptop-edit-test'
    os = 'Windows 11 Pro'
    osVersion = '24H2-EDIT-TEST'
    loggedOnUser = 'CORP\smoke-user'
    firmware = '9.9.9-edit'
    manufacturer = 'Edit Maker'
    model = 'Edit Model'
    serial = 'EDIT-SERIAL-001'
    cpuModel = 'Edit CPU'
    cpuCores = 12
    memoryGb = 48
    memoryModules = @(
      @{ slot = 'DIMM_A1'; capacityGb = 16; inUse = $true },
      @{ slot = 'Slot 2'; capacityGb = $null; inUse = $false }
    )
    diskGb = 1024
    openPorts = $manualPorts
  } | ConvertTo-Json -Depth 6
  $edited = Invoke-RestMethod -Uri "$baseUrl/api/assets/$assetId" -Method Patch -ContentType 'application/json' -Body $editBody -WebSession $session -TimeoutSec 10
  $manualKeys = @('tcp/8443/manual-https', 'udp/5353/manual-mdns')
  $manualKeyText = $manualKeys -join '|'
  $savedKeyText = (Get-ServiceKeys -Ports $edited.asset.openPorts) -join '|'
  if ($savedKeyText -ne $manualKeyText) {
    throw 'The saved services do not match the manual service list.'
  }
  if ($edited.asset.osVersion -ne '24H2-EDIT-TEST' -or $edited.asset.model -ne 'Edit Model' -or $edited.asset.cpuCores -ne 12 -or $edited.asset.memoryGb -ne 48) {
    throw 'The saved system profile does not match the edit.'
  }
  $editedModules = @($edited.asset.memoryModules)
  if ($editedModules.Count -ne 2 -or @($editedModules | Where-Object { $_.inUse }).Count -ne 1) {
    throw 'The saved memory modules do not match the edit.'
  }
  if (@($edited.manualFields) -notcontains 'openPorts' -or @($edited.manualFields) -notcontains 'osVersion' -or @($edited.manualFields) -notcontains 'model') {
    throw 'The edited profile or service fields are not marked as manual.'
  }
  Write-Host 'OK: system profile fields and two manual services were saved and marked as manual.'

  Wait-DemoScan -BaseUrl $baseUrl -Session $session -Target $target -Name 'Asset edit smoke demo rescan'
  $afterDemo = Invoke-RestMethod -Uri "$baseUrl/api/assets/$assetId" -WebSession $session -TimeoutSec 10
  $afterDemoKeyText = (Get-ServiceKeys -Ports $afterDemo.asset.openPorts) -join '|'
  if ($afterDemoKeyText -ne $manualKeyText) {
    throw 'The demo rescan changed the manual service list.'
  }
  if ($afterDemo.asset.osVersion -ne '24H2-EDIT-TEST' -or $afterDemo.asset.model -ne 'Edit Model') {
    throw 'The demo rescan changed the manual system profile.'
  }
  Write-Host 'OK: the demo rescan kept the manual profile values and services.'

  $helperPath = Join-Path $TempDir 'apply-conflict-rescan.mjs'
  $helper = @'
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const dbUrl = pathToFileURL(path.join(process.env.SIGHTLINE_ROOT, 'server', 'db.ts')).href;
const db = await import(dbUrl);
db.initSchema();
db.upsertDiscoveredAsset({
  hostname: 'rescan-conflict-host',
  ip: process.env.SIGHTLINE_TARGET,
  type: 'workstation',
  os: 'Windows 99 Conflict',
  osVersion: '99.0-CONFLICT',
  manufacturer: 'Conflict Maker',
  model: 'Conflict Model',
  serial: 'CONFLICT-SERIAL',
  cpuModel: 'Conflict CPU',
  cpuCores: 2,
  memoryGb: 2,
  memoryModules: [{ slot: 'DIMM_A1', capacityGb: 4, inUse: true }],
  diskGb: 1,
  openPorts: [{ port: 9999, protocol: 'tcp', service: 'scanned-conflict' }],
  sources: ['wmi'],
}, 'wmi', null);
console.log('CONFLICT_SCAN_APPLIED');
'@
  Set-Content -Path $helperPath -Value $helper -Encoding Ascii
  $oldRoot = $env:SIGHTLINE_ROOT
  $oldTarget = $env:SIGHTLINE_TARGET
  try {
    $env:SIGHTLINE_DATA_DIR = $TempDir
    $env:SIGHTLINE_ROOT = $Root
    $env:SIGHTLINE_TARGET = $target
    $helperOutput = & node --import tsx $helperPath 2>&1
    $helperExit = $LASTEXITCODE
  } finally {
    $env:SIGHTLINE_DATA_DIR = $OldDataDir
    $env:SIGHTLINE_ROOT = $oldRoot
    $env:SIGHTLINE_TARGET = $oldTarget
  }
  if ($helperExit -ne 0 -or -not (($helperOutput | Out-String).Contains('CONFLICT_SCAN_APPLIED'))) {
    throw "The conflicting rescan helper failed: $($helperOutput | Out-String)"
  }

  $afterConflict = Invoke-RestMethod -Uri "$baseUrl/api/assets/$assetId" -WebSession $session -TimeoutSec 10
  $afterConflictKeyText = (Get-ServiceKeys -Ports $afterConflict.asset.openPorts) -join '|'
  if ($afterConflictKeyText -ne $manualKeyText) {
    throw 'A conflicting scan replaced the manual service list.'
  }
  if ($afterConflict.asset.osVersion -ne '24H2-EDIT-TEST' -or $afterConflict.asset.model -ne 'Edit Model') {
    throw 'A conflicting scan replaced the manual system profile.'
  }
  $portChange = @($afterConflict.pendingChanges | Where-Object { $_.field -eq 'openPorts' }) | Select-Object -First 1
  if (-not $portChange) {
    throw 'The conflicting scan did not create a pending change for openPorts.'
  }
  $scannedPortServices = @($portChange.scannedValue | ForEach-Object { $_.service })
  $currentPortServices = @($portChange.currentValue | ForEach-Object { $_.service })
  if ($scannedPortServices -notcontains 'scanned-conflict' -or $currentPortServices -notcontains 'manual-https') {
    throw 'The pending openPorts change does not show both the manual and scanned services.'
  }
  $versionChange = @($afterConflict.pendingChanges | Where-Object { $_.field -eq 'osVersion' }) | Select-Object -First 1
  if (-not $versionChange -or $versionChange.currentValue -ne '24H2-EDIT-TEST' -or $versionChange.scannedValue -ne '99.0-CONFLICT') {
    throw 'The pending osVersion change does not show both the manual and scanned values.'
  }
  $moduleChange = @($afterConflict.pendingChanges | Where-Object { $_.field -eq 'memoryModules' }) | Select-Object -First 1
  if (-not $moduleChange -or @($moduleChange.currentValue).Count -ne 2 -or @($moduleChange.scannedValue).Count -ne 1) {
    throw 'The pending memoryModules change does not show both the manual and scanned values.'
  }
  Write-Host 'OK: a conflicting rescan kept the manual profile and service values and recorded pending changes.'

  $dismissBody = '{}'
  $dismissed = Invoke-RestMethod -Uri "$baseUrl/api/assets/$assetId/pending-changes/openPorts/dismiss" -Method Post -ContentType 'application/json' -Body $dismissBody -WebSession $session -TimeoutSec 10
  $dismissedKeyText = (Get-ServiceKeys -Ports $dismissed.asset.openPorts) -join '|'
  if ($dismissedKeyText -ne $manualKeyText) {
    throw 'Keeping the manual value changed the saved services.'
  }
  if (@($dismissed.pendingChanges | Where-Object { $_.field -eq 'openPorts' }).Count -ne 0) {
    throw 'The pending openPorts change was not cleared after keeping the manual value.'
  }
  Write-Host 'OK: keeping the manual value clears the pending service change and keeps the saved services.'
  Write-Host 'Asset editing smoke test passed.'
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

param(
  [string]$WmiUsername = '',
  [string]$Target = '127.0.0.1',
  [int]$TimeoutSeconds = 120,
  [int]$CommandTimeoutSeconds = 10
)

$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TempDir = Join-Path $env:TEMP ("sightline-scanner-smoke-" + [guid]::NewGuid().ToString('N'))
$Stdout = $null
$Stderr = $null
$Proc = $null
$OldPort = $env:PORT
$OldDataDir = $env:SIGHTLINE_DATA_DIR
$OldScannerCallback = $env:SIGHTLINE_SCANNER_CALLBACK_URL
$OldScannerTimeout = $env:SIGHTLINE_SCANNER_TIMEOUT_MS
$OldCommandTimeout = $env:SIGHTLINE_WINDOWS_COMMAND_TIMEOUT_MS
$ExitCode = 0
$ScannerRoot = Join-Path $env:ProgramData 'Sightline\Scanner'
$CommandRoot = Join-Path $env:ProgramData 'Sightline\Command'
$CommandTimeoutMs = [Math]::Max(1000, $CommandTimeoutSeconds * 1000)
$BaselineServices = @()
$BaselineScannerEntries = @()
$BaselineSightlineServices = @()
$BaselineCommandEntries = @()
$BaselineCaptured = $false

function Get-ScannerServiceNames {
  $names = @()
  $services = Get-Service -Name 'SightlineScanner_*' -ErrorAction SilentlyContinue
  foreach ($service in $services) {
    $names += $service.Name
  }
  return $names
}

function Get-ScannerWorkEntries {
  $entries = @()
  if (-not (Test-Path -LiteralPath $ScannerRoot)) {
    return $entries
  }
  $items = Get-ChildItem -LiteralPath $ScannerRoot -Force -ErrorAction SilentlyContinue
  foreach ($item in $items) {
    $entries += $item.FullName
  }
  return $entries
}

function Get-NewScannerItems {
  param(
    [string[]]$BaseServices,
    [string[]]$BaseEntries
  )
  $newServices = @()
  foreach ($name in (Get-ScannerServiceNames)) {
    if ($BaseServices -notcontains $name) {
      $newServices += $name
    }
  }
  $newEntries = @()
  foreach ($entry in (Get-ScannerWorkEntries)) {
    if ($BaseEntries -notcontains $entry) {
      $newEntries += $entry
    }
  }
  return [pscustomobject]@{ Services = $newServices; Entries = $newEntries }
}

function Get-SightlineServiceNames {
  $names = @()
  $services = Get-Service -Name 'Sightline*' -ErrorAction SilentlyContinue
  foreach ($service in $services) {
    $names += $service.Name
  }
  return $names
}

function Get-CommandWorkEntries {
  $entries = @()
  if (-not (Test-Path -LiteralPath $CommandRoot)) {
    return $entries
  }
  $items = Get-ChildItem -LiteralPath $CommandRoot -Force -ErrorAction SilentlyContinue
  foreach ($item in $items) {
    $entries += $item.FullName
  }
  return $entries
}

function Get-NewCommandItems {
  param(
    [string[]]$BaseServices,
    [string[]]$BaseEntries
  )
  $newServices = @()
  foreach ($name in (Get-SightlineServiceNames)) {
    if ($BaseServices -notcontains $name) {
      $newServices += $name
    }
  }
  $newEntries = @()
  foreach ($entry in (Get-CommandWorkEntries)) {
    if ($BaseEntries -notcontains $entry) {
      $newEntries += $entry
    }
  }
  return [pscustomobject]@{ Services = $newServices; Entries = $newEntries }
}

function ConvertTo-ComparableAccount {
  param(
    [string]$Name,
    [string]$ComputerName
  )
  $value = ([string]$Name).Trim()
  if (-not $value) {
    return ''
  }
  if ($value.StartsWith('.\')) {
    $value = "$ComputerName\$($value.Substring(2))"
  } elseif ($value -notmatch '\\') {
    $value = "$ComputerName\$value"
  }
  return $value.ToLowerInvariant()
}

function Test-SameWindowsAccount {
  param(
    [string]$Actual,
    [string]$Expected,
    [string]$ComputerName
  )
  $actualKey = ConvertTo-ComparableAccount -Name $Actual -ComputerName $ComputerName
  $expectedKey = ConvertTo-ComparableAccount -Name $Expected -ComputerName $ComputerName
  return $actualKey -ne '' -and $actualKey -eq $expectedKey
}

function Invoke-WindowsCommandSmokeOutput {
  param(
    [string]$BaseUrl,
    $Session,
    [string]$AssetId,
    [string]$Shell,
    [string]$Command,
    [string]$Marker,
    [string]$ExpectedAccount,
    [string]$ComputerName,
    [int]$RequestTimeoutSeconds
  )
  $body = @{ shell = $Shell; command = $Command } | ConvertTo-Json
  $result = Invoke-RestMethod -Uri "$BaseUrl/api/assets/$AssetId/windows-command" -Method Post -ContentType 'application/json' -Body $body -WebSession $Session -TimeoutSec $RequestTimeoutSeconds
  if (-not $result.ok -or $result.timedOut -or $result.exitCode -ne 0) {
    throw "$Shell command check failed. Exit code: $($result.exitCode). Timed out: $($result.timedOut). Stdout: $($result.stdout). Stderr: $($result.stderr)."
  }
  if ($result.shell -ne $Shell) {
    throw "Command runner returned shell '$($result.shell)', expected '$Shell'."
  }
  $output = [string]$result.stdout
  if (-not $output.Contains($Marker)) {
    throw "Command runner $Shell did not return the expected output marker '$Marker'. Output: $output"
  }
  $accountLine = @($output -split "\r?\n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne $Marker -and $_ -match '\\' }) | Select-Object -First 1
  if (-not $accountLine) {
    throw "Command runner $Shell did not return the current account name. Output: $output"
  }
  if (-not (Test-SameWindowsAccount -Actual $accountLine -Expected $ExpectedAccount -ComputerName $ComputerName)) {
    throw "Command runner $Shell ran as '$accountLine', expected the discovery account '$ExpectedAccount'."
  }
  Write-Host "OK: $Shell ran as $accountLine and returned output."
}

function Invoke-WindowsCommandSmokeTimeout {
  param(
    [string]$BaseUrl,
    $Session,
    [string]$AssetId,
    [string]$Shell,
    [string]$Command,
    [int]$CommandTimeoutMs,
    [int]$RequestTimeoutSeconds
  )
  $body = @{ shell = $Shell; command = $Command } | ConvertTo-Json
  $result = Invoke-RestMethod -Uri "$BaseUrl/api/assets/$AssetId/windows-command" -Method Post -ContentType 'application/json' -Body $body -WebSession $Session -TimeoutSec $RequestTimeoutSeconds
  if (-not $result.ok) {
    throw "$Shell timeout check did not return a successful command runner response."
  }
  if (-not $result.timedOut) {
    throw "$Shell command did not time out. Exit code: $($result.exitCode). Stdout: $($result.stdout)."
  }
  if ($null -ne $result.exitCode) {
    throw "$Shell timed-out command returned exit code $($result.exitCode), expected no exit code."
  }
  if ([long]$result.durationMs -lt ([long]$CommandTimeoutMs - 1000)) {
    throw "$Shell command timed out too early after $($result.durationMs) ms (configured timeout $CommandTimeoutMs ms)."
  }
  if ([long]$result.durationMs -gt ([long]$CommandTimeoutMs + 15000)) {
    throw "$Shell command timed out too late after $($result.durationMs) ms (configured timeout $CommandTimeoutMs ms)."
  }
  Write-Host "OK: $Shell command timed out after $($result.durationMs) ms without an exit code."
}

function Wait-WindowsCommandSmokeCleanup {
  param(
    [string]$Label,
    [string[]]$BaseServices,
    [string[]]$BaseEntries
  )
  $deadline = (Get-Date).AddSeconds(30)
  $leftovers = $null
  while ((Get-Date) -lt $deadline) {
    $leftovers = Get-NewCommandItems -BaseServices $BaseServices -BaseEntries $BaseEntries
    if (@($leftovers.Services).Count -eq 0 -and @($leftovers.Entries).Count -eq 0) {
      return
    }
    Start-Sleep -Milliseconds 500
  }
  $leftServices = @($leftovers.Services) -join ', '
  $leftEntries = @($leftovers.Entries) -join ', '
  throw "Command runner cleanup left items behind after $Label. Services: [$leftServices]. Files: [$leftEntries]."
}

function Invoke-ScannerSmokeScan {
  param(
    [string]$BaseUrl,
    $Session,
    [string]$Name,
    [string]$Target,
    [string]$CredentialId,
    [int]$TimeoutSeconds
  )
  $scanBody = @{
    name = $Name
    target = $Target
    mode = 'live'
    profile = 'windows-wmi'
    protocols = @('wmi')
    credentialIds = @($CredentialId)
  } | ConvertTo-Json -Depth 4
  $scanCreated = Invoke-RestMethod -Uri "$BaseUrl/api/scans" -Method Post -ContentType 'application/json' -Body $scanBody -WebSession $Session -TimeoutSec 15
  $scanId = $scanCreated.scan.id
  Write-Host "OK: live WMI scan $scanId started for $Target."

  $scanFinished = $null
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    $scanState = Invoke-RestMethod -Uri "$BaseUrl/api/scans/$scanId" -WebSession $Session -TimeoutSec 5
    if ($scanState.status -eq 'completed' -or $scanState.status -eq 'failed') {
      $scanFinished = $scanState
      break
    }
    Start-Sleep -Milliseconds 500
  }
  if (-not $scanFinished) {
    throw "Scanner smoke scan did not finish within $TimeoutSeconds seconds."
  }
  if ($scanFinished.status -ne 'completed') {
    $lastLogs = @($scanFinished.logs | Select-Object -Last 6 | ForEach-Object { $_.message }) -join ' | '
    throw "Scanner smoke scan failed: $($scanFinished.error) $lastLogs"
  }
  $fallbackLogs = @($scanFinished.logs | Where-Object { $_.message -match 'Local scanner .* failed:' })
  if ($fallbackLogs.Count -gt 0) {
    throw "The temporary scanner failed and Sightline fell back to direct WMI: $($fallbackLogs[0].message)"
  }
  $localScannerLogs = @($scanFinished.logs | Where-Object { $_.message -eq 'Windows inventory returned for 1 of 1 host (1 local scanner, 0 direct WMI)' })
  if ($localScannerLogs.Count -lt 1) {
    $wmiLogs = @($scanFinished.logs | Where-Object { $_.message -match 'Windows inventory returned|Deploying a temporary|Local scanner' } | ForEach-Object { $_.message }) -join ' | '
    throw "The scan did not report one local scanner result. $wmiLogs"
  }
  Write-Host 'OK: the temporary scanner service returned the Windows facts.'
}

try {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($identity)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this smoke test from an elevated PowerShell window (Run as Administrator). The temporary scanner service needs administrator rights.'
  }
  if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
    throw 'npm.cmd was not found on PATH. Install Node.js 24 or newer from https://nodejs.org/en/download.'
  }
  if (-not (Test-Path (Join-Path $Root 'dist\index.html'))) {
    throw 'The UI build is missing. Run npm install and npm run build first.'
  }
  foreach ($file in @('scanner.ps1', 'scanner-bootstrap.ps1', 'scanner-service.cs', 'command-bootstrap.ps1', 'command-agent.ps1')) {
    if (-not (Test-Path (Join-Path $PSScriptRoot $file))) {
      throw "Scanner file $file was not found in $PSScriptRoot."
    }
  }

  if (-not $WmiUsername) {
    $WmiUsername = $identity.Name
  }
  $securePassword = Read-Host -AsSecureString -Prompt "Windows password for $WmiUsername (used once for the WMI profile, not saved)"
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
  try {
    $WmiPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
  }
  if (-not $WmiPassword) {
    throw 'A Windows password is required to run the live WMI scan.'
  }

  $localComputer = Get-CimInstance -ClassName Win32_ComputerSystem
  $localOs = Get-CimInstance -ClassName Win32_OperatingSystem
  $loggedOnUser = ([string]$localComputer.UserName).Trim()
  if (-not $loggedOnUser) {
    throw 'Win32_ComputerSystem.UserName is empty. Sign in to Windows with a desktop session and run the smoke test again.'
  }

  $BaselineServices = @(Get-ScannerServiceNames)
  $BaselineScannerEntries = @(Get-ScannerWorkEntries)
  $BaselineSightlineServices = @(Get-SightlineServiceNames)
  $BaselineCommandEntries = @(Get-CommandWorkEntries)
  $BaselineCaptured = $true

  Set-Location $Root

  $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
  $listener.Stop()

  New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
  $env:PORT = [string]$port
  $env:SIGHTLINE_DATA_DIR = $TempDir
  $env:SIGHTLINE_SCANNER_CALLBACK_URL = "http://127.0.0.1:$port"
  $env:SIGHTLINE_SCANNER_TIMEOUT_MS = '60000'
  $env:SIGHTLINE_WINDOWS_COMMAND_TIMEOUT_MS = [string]$CommandTimeoutMs
  $Stdout = Join-Path $TempDir 'app.log'
  $Stderr = Join-Path $TempDir 'app-error.log'
  $Proc = Start-Process -FilePath $env:ComSpec -ArgumentList @('/d', '/c', 'npm start') -WorkingDirectory $Root -WindowStyle Hidden -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr -PassThru
  $env:PORT = $OldPort
  $env:SIGHTLINE_DATA_DIR = $OldDataDir
  $env:SIGHTLINE_SCANNER_CALLBACK_URL = $OldScannerCallback
  $env:SIGHTLINE_SCANNER_TIMEOUT_MS = $OldScannerTimeout
  $env:SIGHTLINE_WINDOWS_COMMAND_TIMEOUT_MS = $OldCommandTimeout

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
    username = 'smoke-admin@example.com'
    displayName = 'Smoke Test Admin'
    password = 'SmokeTestPass123!'
  } | ConvertTo-Json
  $null = Invoke-RestMethod -Uri "$baseUrl/api/auth/setup" -Method Post -ContentType 'application/json' -Body $setupBody -WebSession $session -TimeoutSec 10
  Write-Host 'OK: Sightline is running with a temporary database.'

  $credBody = @{
    name = 'Scanner smoke test WMI profile'
    kind = 'wmi'
    hostHint = $Target
    username = $WmiUsername
    fields = @{}
    secret = @{ password = $WmiPassword }
  } | ConvertTo-Json -Depth 4
  $credResult = Invoke-RestMethod -Uri "$baseUrl/api/credentials" -Method Post -ContentType 'application/json' -Body $credBody -WebSession $session -TimeoutSec 10
  Write-Host "OK: WMI test profile created for $WmiUsername."

  $null = Invoke-ScannerSmokeScan -BaseUrl $baseUrl -Session $session -Name 'Scanner smoke test' -Target $Target -CredentialId $credResult.credential.id -TimeoutSeconds $TimeoutSeconds

  $inventory = Invoke-RestMethod -Uri "$baseUrl/api/assets?search=$Target&pageSize=50" -WebSession $session -TimeoutSec 10
  $asset = @($inventory.items | Where-Object { $_.ip -eq $Target }) | Select-Object -First 1
  if (-not $asset) {
    throw "The scan did not create an asset for $Target."
  }
  if (@($asset.tags) -notcontains 'local-scanner') {
    throw "The asset does not have the local-scanner tag. Tags: $(@($asset.tags) -join ', ')"
  }
  if (@($asset.tags) -notcontains 'wmi-verified') {
    throw "The asset does not have the wmi-verified tag. Tags: $(@($asset.tags) -join ', ')"
  }
  if ($asset.hostname -ne $localComputer.Name) {
    throw "The scanner returned hostname '$($asset.hostname)', expected '$($localComputer.Name)'."
  }
  if ($asset.osVersion -ne $localOs.Version) {
    throw "The scanner returned OS version '$($asset.osVersion)', expected '$($localOs.Version)'."
  }
  if ($asset.loggedOnUser -ne $loggedOnUser) {
    throw "The scanner returned logged-on user '$($asset.loggedOnUser)', expected '$loggedOnUser'."
  }
  $assetModules = @($asset.memoryModules)
  if ($assetModules.Count -eq 0) {
    throw 'The scanner returned no memory modules or slots.'
  }
  $usedAssetModules = @($assetModules | Where-Object { $_.inUse -eq $true })
  if ($usedAssetModules.Count -eq 0) {
    throw 'The scanner did not mark any memory module as in use.'
  }
  foreach ($module in $assetModules) {
    if (-not $module.slot) {
      throw 'A memory module has no slot label.'
    }
  }
  if ($null -eq $asset.shares) {
    throw 'The scanner result has no shares list.'
  }
  $assetShares = @($asset.shares)
  foreach ($share in $assetShares) {
    if (-not $share.name) {
      throw 'A Windows share has no name.'
    }
  }
  if ($null -eq $asset.printers) {
    throw 'The scanner result has no printers list.'
  }
  $assetPrinters = @($asset.printers)
  foreach ($printer in $assetPrinters) {
    if (-not $printer.name) {
      throw 'A printer has no name.'
    }
    if ($printer.kind -ne 'local' -and $printer.kind -ne 'network') {
      throw "Printer $($printer.name) has an invalid kind."
    }
  }
  Write-Host "OK: the scanner result reached asset $($asset.hostname) with OS $($asset.os) $($asset.osVersion), $($assetModules.Count) memory slots ($($usedAssetModules.Count) in use), $($assetShares.Count) shares and $($assetPrinters.Count) printers."

  $localIpAddresses = @()
  foreach ($adapter in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' -ErrorAction SilentlyContinue)) {
    foreach ($address in @($adapter.IPAddress)) {
      $ipText = ([string]$address).Trim()
      if ($ipText -match '^\d{1,3}(\.\d{1,3}){3}$') { $localIpAddresses += $ipText }
    }
  }
  $localIpAddresses = @($localIpAddresses | Sort-Object -Unique)
  if ($localIpAddresses.Count -eq 0) {
    throw 'No enabled IPv4 adapter configuration was found on this Windows host.'
  }
  $assetIpConfigurations = @($asset.ipConfigurations | Where-Object { $_ -and $_.ip })
  if ($assetIpConfigurations.Count -eq 0) {
    throw "The asset does not have IP configurations. Expected: $($localIpAddresses -join ', ')"
  }
  $assetConfiguredIps = @($assetIpConfigurations | ForEach-Object { [string]$_.ip } | Sort-Object -Unique)
  if (($assetConfiguredIps -join ',') -ne ($localIpAddresses -join ',')) {
    throw "Asset IP configurations do not match the host. Asset: $($assetConfiguredIps -join ', '). Host: $($localIpAddresses -join ', ')."
  }
  Write-Host "OK: the asset has $($assetIpConfigurations.Count) IP configurations, including $($assetConfiguredIps -join ', ')."

  $null = Invoke-ScannerSmokeScan -BaseUrl $baseUrl -Session $session -Name 'Scanner smoke test rescan' -Target $Target -CredentialId $credResult.credential.id -TimeoutSeconds $TimeoutSeconds
  $allAssets = Invoke-RestMethod -Uri "$baseUrl/api/assets?pageSize=200" -WebSession $session -TimeoutSec 10
  $matchingAssets = @($allAssets.items | Where-Object { $_.ip -eq $Target -or $_.hostname -eq $localComputer.Name })
  if ([int]$allAssets.total -ne 1 -or $matchingAssets.Count -ne 1) {
    throw "Expected one asset after two scans, found total $($allAssets.total) and $($matchingAssets.Count) for $($localComputer.Name)."
  }
  if ($matchingAssets[0].id -ne $asset.id) {
    throw "The rescan created a different asset. Expected $($asset.id), found $($matchingAssets[0].id)."
  }
  $rescannedIpConfigurations = @($matchingAssets[0].ipConfigurations | Where-Object { $_ -and $_.ip })
  if ($rescannedIpConfigurations.Count -eq 0) {
    throw 'The asset lost its IP configurations after the rescan.'
  }
  Write-Host "OK: the rescan kept one asset ($($asset.id)) with $($rescannedIpConfigurations.Count) IP configurations."

  $localAppNames = @()
  foreach ($regPath in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    foreach ($item in (Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue)) {
      if ([int]$item.SystemComponent -eq 1) { continue }
      if ($item.ParentKeyName) { continue }
      $displayName = ([string]$item.DisplayName).Trim()
      if ($displayName) { $localAppNames += $displayName }
    }
  }
  $assetApps = @($asset.installedApps)
  if ($assetApps.Count -eq 0) {
    throw 'The scanner returned no installed applications.'
  }
  $assetAppNames = @($assetApps | ForEach-Object { [string]$_.name })
  $matchedApp = $null
  foreach ($candidate in $localAppNames) {
    if ($assetAppNames -contains $candidate) { $matchedApp = $candidate; break }
  }
  if (-not $matchedApp) {
    throw 'Installed applications from the Windows registry did not reach the asset data.'
  }
  Write-Host "OK: the scanner returned $($assetApps.Count) installed applications, including $matchedApp."
  $encodedApp = [uri]::EscapeDataString($matchedApp)
  $appSearch = Invoke-RestMethod -Uri "$baseUrl/api/assets?search=$encodedApp&pageSize=50" -WebSession $session -TimeoutSec 10
  $foundByApp = @($appSearch.items | Where-Object { $_.id -eq $asset.id })
  if ($foundByApp.Count -ne 1) {
    throw "Searching assets for installed application '$matchedApp' did not return asset $($asset.id)."
  }
  Write-Host "OK: searching assets by installed application $matchedApp finds $($asset.hostname)."

  $csvPath = Join-Path $TempDir 'scanner-assets.csv'
  Invoke-WebRequest -Uri "$baseUrl/api/export/assets.csv" -WebSession $session -OutFile $csvPath -UseBasicParsing -TimeoutSec 20
  $csvRow = @(Import-Csv -Path $csvPath -Encoding UTF8 | Where-Object { $_.'Asset ID' -eq $asset.id }) | Select-Object -First 1
  if (-not $csvRow) {
    throw "CSV export does not include asset $($asset.id)."
  }
  if ($csvRow.'Logged-on user' -ne $loggedOnUser) {
    throw "CSV export logged-on user is '$($csvRow.'Logged-on user')', expected '$loggedOnUser'."
  }
  if (-not ([string]$csvRow.'Installed apps').Contains($matchedApp)) {
    throw "CSV export installed apps do not include $matchedApp."
  }
  Write-Host "OK: logged-on user $loggedOnUser and installed apps appear in the asset data and CSV export."

  $cleanedUp = $false
  $leftovers = $null
  $cleanupDeadline = (Get-Date).AddSeconds(30)
  while ((Get-Date) -lt $cleanupDeadline) {
    $leftovers = Get-NewScannerItems -BaseServices $BaselineServices -BaseEntries $BaselineScannerEntries
    if (@($leftovers.Services).Count -eq 0 -and @($leftovers.Entries).Count -eq 0) {
      $cleanedUp = $true
      break
    }
    Start-Sleep -Milliseconds 500
  }
  if (-not $cleanedUp) {
    $leftServices = @($leftovers.Services) -join ', '
    $leftEntries = @($leftovers.Entries) -join ', '
    throw "Temporary scanner cleanup left items behind. Services: [$leftServices]. Files: [$leftEntries]."
  }
  Write-Host 'OK: the temporary scanner service and its files were removed.'

  $commandDetail = Invoke-RestMethod -Uri "$baseUrl/api/assets/$($asset.id)" -WebSession $session -TimeoutSec 10
  if (-not $commandDetail.windowsCommandAvailable) {
    throw 'The asset does not report the Windows command runner as available.'
  }

  $psMarker = 'SIGHTLINE_PS_SMOKE_OK_' + [guid]::NewGuid().ToString('N')
  $psCommand = "Write-Output '$psMarker'; [System.Security.Principal.WindowsIdentity]::GetCurrent().Name"
  Invoke-WindowsCommandSmokeOutput -BaseUrl $baseUrl -Session $session -AssetId $asset.id -Shell 'powershell' -Command $psCommand -Marker $psMarker -ExpectedAccount $WmiUsername -ComputerName $localComputer.Name -RequestTimeoutSeconds 120
  Wait-WindowsCommandSmokeCleanup -Label 'PowerShell output' -BaseServices $BaselineSightlineServices -BaseEntries $BaselineCommandEntries

  $cmdMarker = 'SIGHTLINE_CMD_SMOKE_OK_' + [guid]::NewGuid().ToString('N')
  $cmdCommand = "echo $cmdMarker & whoami"
  Invoke-WindowsCommandSmokeOutput -BaseUrl $baseUrl -Session $session -AssetId $asset.id -Shell 'cmd' -Command $cmdCommand -Marker $cmdMarker -ExpectedAccount $WmiUsername -ComputerName $localComputer.Name -RequestTimeoutSeconds 120
  Wait-WindowsCommandSmokeCleanup -Label 'Command Prompt output' -BaseServices $BaselineSightlineServices -BaseEntries $BaselineCommandEntries

  Invoke-WindowsCommandSmokeTimeout -BaseUrl $baseUrl -Session $session -AssetId $asset.id -Shell 'powershell' -Command 'Start-Sleep -Seconds 30' -CommandTimeoutMs $CommandTimeoutMs -RequestTimeoutSeconds 120
  Wait-WindowsCommandSmokeCleanup -Label 'PowerShell timeout' -BaseServices $BaselineSightlineServices -BaseEntries $BaselineCommandEntries

  Invoke-WindowsCommandSmokeTimeout -BaseUrl $baseUrl -Session $session -AssetId $asset.id -Shell 'cmd' -Command 'ping -n 60 127.0.0.1 >nul' -CommandTimeoutMs $CommandTimeoutMs -RequestTimeoutSeconds 120
  Wait-WindowsCommandSmokeCleanup -Label 'Command Prompt timeout' -BaseServices $BaselineSightlineServices -BaseEntries $BaselineCommandEntries

  Write-Host 'OK: PowerShell and Command Prompt ran under the discovery account, returned output, timed out, and left no temporary files or services.'
  Write-Host 'Scanner and command runner smoke test passed.'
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
  $env:SIGHTLINE_SCANNER_CALLBACK_URL = $OldScannerCallback
  $env:SIGHTLINE_SCANNER_TIMEOUT_MS = $OldScannerTimeout
  $env:SIGHTLINE_WINDOWS_COMMAND_TIMEOUT_MS = $OldCommandTimeout
  if ($ExitCode -ne 0 -and $BaselineCaptured) {
    try {
      $remaining = Get-NewScannerItems -BaseServices $BaselineServices -BaseEntries $BaselineScannerEntries
      $remainingCommands = Get-NewCommandItems -BaseServices $BaselineSightlineServices -BaseEntries $BaselineCommandEntries
      $leftoverServices = @(@($remaining.Services) + @($remainingCommands.Services) | Sort-Object -Unique)
      $leftoverEntries = @(@($remaining.Entries) + @($remainingCommands.Entries) | Sort-Object -Unique)
      foreach ($name in $leftoverServices) {
        & sc.exe stop $name 2>$null | Out-Null
        & sc.exe delete $name 2>$null | Out-Null
      }
      Start-Sleep -Milliseconds 500
      foreach ($entry in $leftoverEntries) {
        Remove-Item -LiteralPath $entry -Recurse -Force -ErrorAction SilentlyContinue
      }
      if ($leftoverServices.Count -gt 0 -or $leftoverEntries.Count -gt 0) {
        Write-Host 'Removed leftover scanner or command runner services and files from the failed smoke test.'
      }
    } catch {
    }
  }
  if (Test-Path $TempDir) {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

exit $ExitCode

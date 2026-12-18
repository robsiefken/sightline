$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TempDir = Join-Path $env:TEMP ("sightline-updater-smoke-" + [guid]::NewGuid().ToString('N'))
$Supervisor = $null
$HealthProc = $null
$LogFile = $null
$UpdaterOut = $null
$UpdaterErr = $null
$ExitCode = 0

function Invoke-SmokeGit {
  param(
    [string]$ErrorMessage,
    [string[]]$GitArgs
  )
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $output = & git @GitArgs 2>&1
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }
  if ($code -ne 0) {
    $detail = ($output | Out-String).Trim()
    throw "$ErrorMessage $detail"
  }
  return $output
}

function Stop-SmokeProcess {
  param($TargetProcess)
  if ($TargetProcess -and -not $TargetProcess.HasExited) {
    & taskkill.exe /PID $TargetProcess.Id /T /F 2>$null | Out-Null
  }
}

try {
  foreach ($command in @('git', 'node.exe', 'powershell.exe')) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
      throw "$command was not found on PATH."
    }
  }
  $nodeExe = (Get-Command 'node.exe').Source
  $sourceUpdater = Join-Path $Root 'scripts\windows\auto-update.ps1'
  if (-not (Test-Path $sourceUpdater)) {
    throw "Updater script not found at $sourceUpdater."
  }

  $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
  $listener.Stop()

  New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
  $repoDir = Join-Path $TempDir 'repo'
  $pushDir = Join-Path $TempDir 'pusher'
  $remoteDir = Join-Path $TempDir 'remote.git'

  # Create a temporary repository at the old updater script.
  $null = Invoke-SmokeGit -ErrorMessage 'Could not create the temporary repository.' -GitArgs @('init', $repoDir)
  $null = Invoke-SmokeGit -ErrorMessage 'Could not set the temporary branch.' -GitArgs @('-C', $repoDir, 'symbolic-ref', 'HEAD', 'refs/heads/main')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary repository.' -GitArgs @('-C', $repoDir, 'config', 'user.name', 'Sightline Smoke Test')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary repository.' -GitArgs @('-C', $repoDir, 'config', 'user.email', 'smoke-test@example.com')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary repository.' -GitArgs @('-C', $repoDir, 'config', 'commit.gpgsign', 'false')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary repository.' -GitArgs @('-C', $repoDir, 'config', 'core.autocrlf', 'false')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary repository.' -GitArgs @('-C', $repoDir, 'config', 'protocol.file.allow', 'always')
  $repoUpdaterDir = Join-Path $repoDir 'scripts\windows'
  New-Item -ItemType Directory -Force -Path $repoUpdaterDir | Out-Null
  Copy-Item -Path $sourceUpdater -Destination (Join-Path $repoUpdaterDir 'auto-update.ps1')
  Copy-Item -Path (Join-Path $Root 'package.json') -Destination (Join-Path $repoDir 'package.json')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not commit the initial temporary files.' -GitArgs @('-C', $repoDir, 'add', 'scripts/windows/auto-update.ps1', 'package.json')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not commit the initial temporary files.' -GitArgs @('-C', $repoDir, 'commit', '-m', 'Initial updater smoke test commit')

  # Create a bare remote and push the old commit with an upstream branch.
  $null = Invoke-SmokeGit -ErrorMessage 'Could not create the temporary remote.' -GitArgs @('init', '--bare', $remoteDir)
  $null = Invoke-SmokeGit -ErrorMessage 'Could not set the temporary remote branch.' -GitArgs @('-C', $remoteDir, 'symbolic-ref', 'HEAD', 'refs/heads/main')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not connect the temporary remote.' -GitArgs @('-C', $repoDir, 'remote', 'add', 'origin', $remoteDir)
  $null = Invoke-SmokeGit -ErrorMessage 'Could not push the initial temporary commit.' -GitArgs @('-C', $repoDir, 'push', '--quiet', '--set-upstream', 'origin', 'main')

  # Push a new commit that changes auto-update.ps1 from a separate clone.
  $null = Invoke-SmokeGit -ErrorMessage 'Could not clone the temporary remote.' -GitArgs @('clone', '--quiet', $remoteDir, $pushDir)
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary clone.' -GitArgs @('-C', $pushDir, 'config', 'user.name', 'Sightline Smoke Test')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary clone.' -GitArgs @('-C', $pushDir, 'config', 'user.email', 'smoke-test@example.com')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary clone.' -GitArgs @('-C', $pushDir, 'config', 'commit.gpgsign', 'false')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary clone.' -GitArgs @('-C', $pushDir, 'config', 'core.autocrlf', 'false')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not configure the temporary clone.' -GitArgs @('-C', $pushDir, 'config', 'protocol.file.allow', 'always')
  $pushUpdater = Join-Path $pushDir 'scripts\windows\auto-update.ps1'
  $originalScript = [System.IO.File]::ReadAllText($pushUpdater)
  $workerStartLine = 'Write-Log "Updater started. Port $Port. Check interval $IntervalSeconds seconds."'
  if (-not $originalScript.Contains($workerStartLine)) {
    throw 'Could not find the worker start line in auto-update.ps1.'
  }
  $markerLine = "Write-Log 'Smoke test reloaded updater script.'"
  $updatedScript = $originalScript.Replace($workerStartLine, $workerStartLine + "`r`n" + $markerLine)
  $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
  [System.IO.File]::WriteAllText($pushUpdater, $updatedScript, $utf8NoBom)
  $null = Invoke-SmokeGit -ErrorMessage 'Could not commit the updater script change.' -GitArgs @('-C', $pushDir, 'add', 'scripts/windows/auto-update.ps1')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not commit the updater script change.' -GitArgs @('-C', $pushDir, 'commit', '-m', 'Update updater script for smoke test')
  $secondCommit = ((Invoke-SmokeGit -ErrorMessage 'Could not read the updated commit.' -GitArgs @('-C', $pushDir, 'rev-parse', 'HEAD')) | Out-String).Trim()
  $null = Invoke-SmokeGit -ErrorMessage 'Could not push the updater script change.' -GitArgs @('-C', $pushDir, 'push', '--quiet', 'origin', 'main')

  # Make a local allowScripts-only package.json edit. The updater must restore it before the pull.
  $repoPackage = Join-Path $repoDir 'package.json'
  $localEditScript = @'
const fs = require('fs');
const packagePath = process.argv[1];
const pkg = JSON.parse(fs.readFileSync(packagePath, 'utf8'));
pkg.allowScripts = { ...(pkg.allowScripts || {}), 'smoke-test-local': true };
fs.writeFileSync(packagePath, JSON.stringify(pkg, null, 2) + '\n');
'@
  $null = & $nodeExe -e $localEditScript $repoPackage
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not create the local allowScripts package.json edit.'
  }
  $localDiff = ((Invoke-SmokeGit -ErrorMessage 'Could not check the local package.json edit.' -GitArgs @('-C', $repoDir, 'diff', '--name-only', '--', 'package.json')) | Out-String).Trim()
  if ($localDiff -ne 'package.json') {
    throw 'The local allowScripts package.json edit was not present before the updater started.'
  }

  # Mark the incoming commit as already built so the test does not run npm ci or npm run build.
  $stateDir = Join-Path $repoDir '.sightline'
  New-Item -ItemType Directory -Force -Path $stateDir, (Join-Path $repoDir 'dist'), (Join-Path $repoDir 'node_modules') | Out-Null
  Set-Content -Path (Join-Path $stateDir 'built-commit') -Value $secondCommit -Encoding ascii
  Set-Content -Path (Join-Path $repoDir 'dist\index.html') -Value '<html></html>' -Encoding ascii

  # Serve /api/health so the updater worker does not start Sightline.
  $healthScript = Join-Path $TempDir 'health-server.mjs'
  $healthLines = @(
    "import http from 'node:http';",
    'const port = Number(process.argv[2]);',
    'http.createServer((req, res) => {',
    "  if (req.url === '/api/health') {",
    '    res.writeHead(200);',
    "    res.end('ok');",
    '  } else {',
    '    res.writeHead(404);',
    '    res.end();',
    '  }',
    "}).listen(port, '127.0.0.1');"
  )
  Set-Content -Path $healthScript -Value $healthLines -Encoding ascii
  $healthOut = Join-Path $TempDir 'health-out.log'
  $healthErr = Join-Path $TempDir 'health-err.log'
  $HealthProc = Start-Process -FilePath $nodeExe -ArgumentList "`"$healthScript`" $port" -WorkingDirectory $TempDir -WindowStyle Hidden -RedirectStandardOutput $healthOut -RedirectStandardError $healthErr -PassThru
  $healthy = $false
  for ($attempt = 0; $attempt -lt 40; $attempt++) {
    if ($HealthProc.HasExited) {
      $detail = ''
      if (Test-Path $healthErr) {
        $detail = (Get-Content -Path $healthErr -Raw -ErrorAction SilentlyContinue)
      }
      throw "The test health server exited early. $detail"
    }
    try {
      $response = Invoke-WebRequest -Uri "http://127.0.0.1:$port/api/health" -UseBasicParsing -TimeoutSec 2
      if ($response.StatusCode -eq 200) {
        $healthy = $true
        break
      }
    } catch {
    }
    Start-Sleep -Milliseconds 250
  }
  if (-not $healthy) {
    throw "The test health server did not answer on port $port."
  }

  # Start the updater supervisor once. The worker pulls the new commit and must reload inside it.
  $repoUpdater = Join-Path $repoDir 'scripts\windows\auto-update.ps1'
  $UpdaterOut = Join-Path $TempDir 'updater-out.log'
  $UpdaterErr = Join-Path $TempDir 'updater-err.log'
  $supervisorArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$repoUpdater`" -Port $port -IntervalSeconds 1"
  $Supervisor = Start-Process -FilePath 'powershell.exe' -ArgumentList $supervisorArgs -WorkingDirectory $repoDir -WindowStyle Hidden -RedirectStandardOutput $UpdaterOut -RedirectStandardError $UpdaterErr -PassThru
  $LogFile = Join-Path $repoDir 'logs\updater.log'

  $deadline = (Get-Date).AddSeconds(30)
  $reloaded = $false
  while ((Get-Date) -lt $deadline) {
    if ($Supervisor.HasExited) {
      throw "The updater supervisor exited early with code $($Supervisor.ExitCode)."
    }
    if (Test-Path $LogFile) {
      try {
        $currentLines = @(Get-Content -Path $LogFile -ErrorAction Stop)
        $workerCount = @($currentLines | Where-Object { $_ -match '^\[[^\]]+\] Updater started\.' }).Count
        $markerCount = @($currentLines | Where-Object { $_ -match 'Smoke test reloaded updater script\.' }).Count
        if ($workerCount -ge 2 -and $markerCount -ge 1) {
          $reloaded = $true
          break
        }
      } catch {
      }
    }
    Start-Sleep -Milliseconds 250
  }
  if (-not $reloaded) {
    throw 'Timed out waiting for auto-update.ps1 to reload its worker after the script change.'
  }
  Start-Sleep -Milliseconds 500
  if ($Supervisor.HasExited) {
    throw "The updater supervisor exited after the reload with code $($Supervisor.ExitCode)."
  }

  $lines = @(Get-Content -Path $LogFile)
  $supervisorStarts = @($lines | Where-Object { $_ -match '^\[[^\]]+\] Updater supervisor started\.' }).Count
  $workerStarts = @($lines | Where-Object { $_ -match '^\[[^\]]+\] Updater started\.' }).Count
  $pulls = @($lines | Where-Object { $_ -match '^\[[^\]]+\] Pulled commit ' }).Count
  $packageRestores = @($lines | Where-Object { $_ -match 'Restored package\.json before update\. Local edits only changed allowScripts\.' }).Count
  $reloadRequests = @($lines | Where-Object { $_ -match 'Updater script changed in the new commit\. Reloading it\.' }).Count
  $reloadStarts = @($lines | Where-Object { $_ -match 'Updater script changed\. Starting the new version\.' }).Count
  $newScriptStarts = @($lines | Where-Object { $_ -match 'Smoke test reloaded updater script\.' }).Count
  $workerErrors = @($lines | Where-Object { $_ -match 'Updater worker stopped with an error' }).Count
  $builds = @($lines | Where-Object { $_ -match 'Installing packages and building commit' }).Count
  $appStarts = @($lines | Where-Object { $_ -match 'Started Sightline \(PID' }).Count
  $updateChecks = @($lines | Where-Object { $_ -match '^\[[^\]]+\] Checking GitHub for updates\.' }).Count

  if ($supervisorStarts -ne 1) {
    throw "Expected one supervisor start, found $supervisorStarts."
  }
  if ($workerStarts -ne 2) {
    throw "Expected two worker starts, found $workerStarts."
  }
  if ($pulls -lt 1) {
    throw 'The updater worker did not pull the script change.'
  }
  if ($updateChecks -lt 1) {
    throw 'The updater worker did not log the start of its GitHub update check.'
  }
  if ($packageRestores -ne 1) {
    throw "Expected one package.json restore before the pull, found $packageRestores."
  }
  $restoreIndex = -1
  $pullIndex = -1
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($restoreIndex -lt 0 -and $lines[$i] -match 'Restored package\.json before update\. Local edits only changed allowScripts\.') { $restoreIndex = $i }
    if ($pullIndex -lt 0 -and $lines[$i] -match '^\[[^\]]+\] Pulled commit ') { $pullIndex = $i }
  }
  if ($restoreIndex -lt 0 -or $pullIndex -lt 0 -or $restoreIndex -ge $pullIndex) {
    throw 'Expected the package.json restore log line before the pull log line.'
  }
  $packageStatus = ((Invoke-SmokeGit -ErrorMessage 'Could not check package.json after the pull.' -GitArgs @('-C', $repoDir, 'status', '--porcelain', '--untracked-files=no', '--', 'package.json')) | Out-String).Trim()
  if ($packageStatus) {
    throw 'package.json still has local changes after the pull.'
  }
  $pulledPackage = Get-Content -Path $repoPackage -Raw
  if ($pulledPackage -match 'smoke-test-local') {
    throw 'The local allowScripts edit stayed in package.json after the pull.'
  }
  if ($reloadRequests -ne 1) {
    throw "Expected one worker reload request, found $reloadRequests."
  }
  if ($reloadStarts -ne 1) {
    throw "Expected one worker reload, found $reloadStarts."
  }
  if ($newScriptStarts -lt 1) {
    throw 'The reloaded worker did not load the new script from disk.'
  }
  if ($workerErrors -ne 0) {
    throw "The updater worker reported $workerErrors error(s)."
  }
  if ($builds -ne 0) {
    throw 'The smoke test unexpectedly ran a package install or build.'
  }
  if ($appStarts -ne 0) {
    throw 'The smoke test unexpectedly started Sightline.'
  }

  # Make a local package.json edit outside allowScripts, then push a remote package.json change.
  # The updater must not pull the new commit and must log a failed update check.
  $blockedLocalScript = @'
const fs = require('fs');
const packagePath = process.argv[1];
const pkg = JSON.parse(fs.readFileSync(packagePath, 'utf8'));
pkg.description = 'smoke-test-local-blocked-pull';
fs.writeFileSync(packagePath, JSON.stringify(pkg, null, 2) + '\n');
'@
  $null = & $nodeExe -e $blockedLocalScript $repoPackage
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not create the local package.json edit outside allowScripts.'
  }
  $blockedDiff = ((Invoke-SmokeGit -ErrorMessage 'Could not check the local package.json edit.' -GitArgs @('-C', $repoDir, 'diff', '--name-only', '--', 'package.json')) | Out-String).Trim()
  if ($blockedDiff -ne 'package.json') {
    throw 'The local package.json edit outside allowScripts was not present.'
  }

  $blockedUpstreamScript = @'
const fs = require('fs');
const packagePath = process.argv[1];
const pkg = JSON.parse(fs.readFileSync(packagePath, 'utf8'));
pkg.description = 'smoke-test-upstream-package-change';
fs.writeFileSync(packagePath, JSON.stringify(pkg, null, 2) + '\n');
'@
  $pushPackage = Join-Path $pushDir 'package.json'
  $null = & $nodeExe -e $blockedUpstreamScript $pushPackage
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not create the remote package.json change for the blocked pull test.'
  }
  $null = Invoke-SmokeGit -ErrorMessage 'Could not commit the remote package.json change.' -GitArgs @('-C', $pushDir, 'add', 'package.json')
  $null = Invoke-SmokeGit -ErrorMessage 'Could not commit the remote package.json change.' -GitArgs @('-C', $pushDir, 'commit', '-m', 'Change package.json for blocked update smoke test')
  $blockedCommit = ((Invoke-SmokeGit -ErrorMessage 'Could not read the blocked update commit.' -GitArgs @('-C', $pushDir, 'rev-parse', 'HEAD')) | Out-String).Trim()
  $null = Invoke-SmokeGit -ErrorMessage 'Could not push the remote package.json change.' -GitArgs @('-C', $pushDir, 'push', '--quiet', 'origin', 'main')

  $blockedDeadline = (Get-Date).AddSeconds(20)
  $blockedLogged = $false
  while ((Get-Date) -lt $blockedDeadline) {
    if ($Supervisor.HasExited) {
      throw "The updater supervisor exited during the blocked pull test with code $($Supervisor.ExitCode)."
    }
    if (Test-Path $LogFile) {
      try {
        $currentLines = @(Get-Content -Path $LogFile -ErrorAction Stop)
        $blockedFailures = @($currentLines | Where-Object { $_ -match 'Update check failed: git pull failed\. Check for local file changes on the laptop\.' }).Count
        if ($blockedFailures -ge 1) {
          $blockedLogged = $true
          break
        }
      } catch {
      }
    }
    Start-Sleep -Milliseconds 250
  }
  if (-not $blockedLogged) {
    throw 'Timed out waiting for the updater to log the blocked package.json pull failure.'
  }
  Start-Sleep -Milliseconds 500
  if ($Supervisor.HasExited) {
    throw "The updater supervisor exited after the blocked pull test with code $($Supervisor.ExitCode)."
  }

  $finalLines = @(Get-Content -Path $LogFile)
  $blockedFailures = @($finalLines | Where-Object { $_ -match 'Update check failed: git pull failed\. Check for local file changes on the laptop\.' }).Count
  $finalPulls = @($finalLines | Where-Object { $_ -match '^\[[^\]]+\] Pulled commit ' }).Count
  $finalPackageRestores = @($finalLines | Where-Object { $_ -match 'Restored package\.json before update\. Local edits only changed allowScripts\.' }).Count
  $finalWorkerStarts = @($finalLines | Where-Object { $_ -match '^\[[^\]]+\] Updater started\.' }).Count
  $finalWorkerErrors = @($finalLines | Where-Object { $_ -match 'Updater worker stopped with an error' }).Count
  $blockedHead = ((Invoke-SmokeGit -ErrorMessage 'Could not check the repository head after the blocked pull test.' -GitArgs @('-C', $repoDir, 'rev-parse', 'HEAD')) | Out-String).Trim()
  if ($finalPulls -ne $pulls) {
    throw 'The updater pulled a commit despite the local package.json edit outside allowScripts.'
  }
  if ($finalPackageRestores -ne $packageRestores) {
    throw 'The updater restored package.json despite local edits outside allowScripts.'
  }
  if ($finalWorkerStarts -ne $workerStarts) {
    throw 'The updater started a new worker despite the blocked pull.'
  }
  if ($finalWorkerErrors -ne 0) {
    throw "The updater worker reported $finalWorkerErrors error(s) during the blocked pull test."
  }
  if ($blockedHead -ne $secondCommit) {
    throw "The updater moved HEAD to $blockedHead instead of keeping $secondCommit."
  }
  if ($blockedHead -eq $blockedCommit) {
    throw 'The updater pulled the blocked commit despite the local package.json edit.'
  }
  $blockedPackage = Get-Content -Path $repoPackage -Raw
  if ($blockedPackage -notmatch 'smoke-test-local-blocked-pull') {
    throw 'The local package.json edit outside allowScripts disappeared after the blocked pull.'
  }
  if ($blockedPackage -match 'smoke-test-upstream-package-change') {
    throw 'The remote package.json change arrived despite the local edit outside allowScripts.'
  }
  $blockedStatus = ((Invoke-SmokeGit -ErrorMessage 'Could not check package.json after the blocked pull.' -GitArgs @('-C', $repoDir, 'status', '--porcelain', '--untracked-files=no', '--', 'package.json')) | Out-String).Trim()
  if (-not $blockedStatus) {
    throw 'package.json is clean after the blocked pull test, so the local edit was lost.'
  }

  Write-Host 'OK: auto-update.ps1 restored package.json, pulled a script change and reloaded the worker without a task restart.'
  Write-Host 'OK: a local package.json edit outside allowScripts blocked the pull and logged the failure.'
  Write-Host "    Supervisor starts: $supervisorStarts; worker starts: $workerStarts; update checks: $updateChecks; package.json restores: $packageRestores; reload requests: $reloadRequests; new script loads: $newScriptStarts; blocked pull failures: $blockedFailures"
  Write-Host 'Updater smoke test passed.'
} catch {
  $ExitCode = 1
  Write-Host "FAIL: $($_.Exception.Message)" -ForegroundColor Red
  if ($LogFile -and (Test-Path $LogFile)) {
    Write-Host '--- updater.log (last 20 lines) ---'
    Get-Content -Path $LogFile -Tail 20
  }
  if ($UpdaterOut -and (Test-Path $UpdaterOut)) {
    $outLines = Get-Content -Path $UpdaterOut -Tail 10
    if ($outLines) {
      Write-Host '--- updater stdout (last 10 lines) ---'
      $outLines
    }
  }
  if ($UpdaterErr -and (Test-Path $UpdaterErr)) {
    $errLines = Get-Content -Path $UpdaterErr -Tail 10
    if ($errLines) {
      Write-Host '--- updater stderr (last 10 lines) ---'
      $errLines
    }
  }
} finally {
  Stop-SmokeProcess -TargetProcess $Supervisor
  Stop-SmokeProcess -TargetProcess $HealthProc
  if ($Supervisor -or $HealthProc) {
    Start-Sleep -Milliseconds 500
  }
  if (Test-Path $TempDir) {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

exit $ExitCode

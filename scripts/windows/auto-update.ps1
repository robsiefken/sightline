param(
  [int]$Port = 3000,
  [int]$IntervalSeconds = 300,
  [switch]$Worker
)

$ErrorActionPreference = 'Stop'
$env:GIT_TERMINAL_PROMPT = '0'
$env:GCM_INTERACTIVE = 'Never'
if (-not $env:GIT_SSH_COMMAND) {
  $env:GIT_SSH_COMMAND = 'ssh -o BatchMode=yes -o ConnectTimeout=15'
}

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$StateDir = Join-Path $Root '.sightline'
$LogDir = Join-Path $Root 'logs'
$LogFile = Join-Path $LogDir 'updater.log'
$BuildLog = Join-Path $LogDir 'build.log'
$PidFile = Join-Path $StateDir 'sightline.pid'
$BuiltFile = Join-Path $StateDir 'built-commit'
$ScriptPath = $PSCommandPath
New-Item -ItemType Directory -Force -Path $StateDir, $LogDir | Out-Null

function Write-Log {
  param([string]$Message)
  $line = '[{0}] {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
  Add-Content -Path $LogFile -Value $line
}

function Limit-Log {
  if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 1MB)) {
    Move-Item -Path $LogFile -Destination "$LogFile.old" -Force
  }
}

function Test-PackageJsonOnlyAllowScripts {
  $packagePath = Join-Path $Root 'package.json'
  $headRaw = (& git -C $Root show HEAD:package.json | Out-String)
  if ($LASTEXITCODE -ne 0) { return $false }
  $script = @'
const fs = require('fs');
const a = JSON.parse(process.env.SIGHTLINE_HEAD_PACKAGE);
const b = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
delete a.allowScripts;
delete b.allowScripts;
const norm = (v) => Array.isArray(v) ? v.map(norm) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, norm(v[k])])) : v;
process.stdout.write(JSON.stringify(norm(a)) === JSON.stringify(norm(b)) ? 'same' : 'different');
'@
  $previous = $env:SIGHTLINE_HEAD_PACKAGE
  try {
    $env:SIGHTLINE_HEAD_PACKAGE = $headRaw
    $result = (& node -e $script $packagePath 2>$null | Out-String).Trim()
    return ($LASTEXITCODE -eq 0 -and $result -eq 'same')
  } catch {
    return $false
  } finally {
    if ($null -eq $previous) {
      Remove-Item Env:SIGHTLINE_HEAD_PACKAGE -ErrorAction SilentlyContinue
    } else {
      $env:SIGHTLINE_HEAD_PACKAGE = $previous
    }
  }
}

function Repair-PackageJsonForPull {
  $packagePath = Join-Path $Root 'package.json'
  if (-not (Test-Path $packagePath)) { return $false }
  $status = @(& git -C $Root status --porcelain --untracked-files=no)
  if ($LASTEXITCODE -ne 0) { return $false }
  $dirty = @($status | Where-Object { $_.Trim() })
  if ($dirty.Count -eq 0) { return $false }
  $paths = @($dirty | ForEach-Object { ($_ -replace '^.. ', '').Trim().Trim('"') })
  if ($paths.Count -ne 1 -or $paths[0] -ne 'package.json') { return $false }
  if (-not (Test-PackageJsonOnlyAllowScripts)) { return $false }
  & git -C $Root checkout --quiet HEAD -- package.json
  if ($LASTEXITCODE -ne 0) { throw 'Could not restore package.json before update.' }
  Write-Log 'Restored package.json before update. Local edits only changed allowScripts.'
  return $true
}

function ConvertTo-ProcessArgument {
  param([string]$Value)
  if ($Value -notmatch '[\s"]') { return $Value }
  return '"' + ($Value -replace '"', '\"') + '"'
}

function Invoke-GitWithTimeout {
  param(
    [string[]]$Arguments,
    [int]$TimeoutSeconds = 45
  )
  $git = Get-Command git.exe -ErrorAction SilentlyContinue
  if (-not $git) { $git = Get-Command git -ErrorAction SilentlyContinue }
  if (-not $git) {
    return [pscustomobject]@{ ExitCode = 127; Output = ''; Error = 'git was not found on PATH.'; TimedOut = $false }
  }
  $allArgs = @('-c', 'credential.interactive=never', '-c', 'http.lowSpeedLimit=1000', '-c', 'http.lowSpeedTime=15') + $Arguments
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $git.Source
  $psi.Arguments = (@($allArgs | ForEach-Object { ConvertTo-ProcessArgument $_ })) -join ' '
  $psi.WorkingDirectory = $Root
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  $psi.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'
  $psi.EnvironmentVariables['GCM_INTERACTIVE'] = 'Never'
  if (-not $psi.EnvironmentVariables['GIT_SSH_COMMAND']) {
    $psi.EnvironmentVariables['GIT_SSH_COMMAND'] = 'ssh -o BatchMode=yes -o ConnectTimeout=15'
  }
  $child = New-Object System.Diagnostics.Process
  $child.StartInfo = $psi
  try {
    if (-not $child.Start()) {
      return [pscustomobject]@{ ExitCode = 1; Output = ''; Error = 'Could not start git.'; TimedOut = $false }
    }
  } catch {
    return [pscustomobject]@{ ExitCode = 1; Output = ''; Error = $_.Exception.Message; TimedOut = $false }
  }
  $outTask = $child.StandardOutput.ReadToEndAsync()
  $errTask = $child.StandardError.ReadToEndAsync()
  if (-not $child.WaitForExit($TimeoutSeconds * 1000)) {
    try { & taskkill.exe /PID $child.Id /T /F 2>$null | Out-Null } catch { }
    try { if (-not $child.HasExited) { $child.Kill() } } catch { }
    try { $child.Dispose() } catch { }
    return [pscustomobject]@{ ExitCode = 124; Output = ''; Error = "git $($Arguments -join ' ') timed out after $TimeoutSeconds seconds."; TimedOut = $true }
  }
  $stdout = ''
  $stderr = ''
  try { $stdout = $outTask.Result } catch { }
  try { $stderr = $errTask.Result } catch { }
  $exitCode = $child.ExitCode
  try { $child.Dispose() } catch { }
  return [pscustomobject]@{ ExitCode = $exitCode; Output = $stdout; Error = $stderr; TimedOut = $false }
}

# Supervisor mode. Start the worker in a new scope so a reload reads auto-update.ps1
# from disk. The old worker returns before a reload, so its health-check loop stops.
if (-not $Worker) {
  Write-Log "Updater supervisor started. Port $Port. Check interval $IntervalSeconds seconds."
  while ($true) {
    $global:SightlineUpdaterReload = $false
    try {
      & $ScriptPath -Port $Port -IntervalSeconds $IntervalSeconds -Worker
    } catch {
      Limit-Log
      Write-Log "Updater worker stopped with an error: $($_.Exception.Message)"
      if (Test-Path (Join-Path $Root '.git')) {
        try {
          $before = (& git -C $Root rev-parse HEAD | Out-String).Trim()
          $null = Repair-PackageJsonForPull
          $pull = Invoke-GitWithTimeout -Arguments @('pull', '--ff-only', '--quiet') -TimeoutSeconds 60
          if ($pull.TimedOut) { throw 'git pull timed out after 60 seconds.' }
          if ($pull.ExitCode -ne 0) { throw 'git pull failed.' }
          $after = (& git -C $Root rev-parse HEAD | Out-String).Trim()
          if ($after -and $after -ne $before) {
            Write-Log "Pulled commit $after after the worker error."
          }
        } catch {
          Write-Log "Update check after the worker error failed: $($_.Exception.Message)"
        }
      }
      Start-Sleep -Seconds 10
      continue
    }
    if ($global:SightlineUpdaterReload) {
      Limit-Log
      Write-Log 'Updater script changed. Starting the new version.'
      continue
    }
    Write-Log 'Updater worker stopped. Starting it again in 10 seconds.'
    Start-Sleep -Seconds 10
  }
  return
}

# Worker mode. The supervisor calls this part again from disk after a script change.

function Test-Sightline {
  try {
    # The public health endpoint answers without sign-in for the local updater.
    $response = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/api/health" -UseBasicParsing -TimeoutSec 3
    return $response.StatusCode -eq 200
  } catch {
    return $false
  }
}

function Get-Npm {
  $npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
  if (-not $npm) { throw 'npm.cmd was not found on PATH. Install Node.js 24 or newer from https://nodejs.org/en/download.' }
  return $npm.Source
}

function Stop-Sightline {
  if (-not (Test-Path $PidFile)) { return }
  $pidText = Get-Content -Path $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($pidText -and $pidText.Trim() -match '^\d+$') {
    $processId = [int]$pidText.Trim()
    $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
    if ($process) {
      & taskkill.exe /PID $processId /T /F 2>$null | Out-Null
      Write-Log "Stopped Sightline process tree $processId."
    }
  }
  Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
}

function Start-Sightline {
  $stdout = Join-Path $LogDir 'app.log'
  $stderr = Join-Path $LogDir 'app-error.log'
  $env:PORT = [string]$Port
  $process = Start-Process -FilePath $env:ComSpec -ArgumentList @('/d', '/c', 'npm start') -WorkingDirectory $Root -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
  Set-Content -Path $PidFile -Value $process.Id -Encoding ascii
  Write-Log "Started Sightline (PID $($process.Id)) on port $Port."
}

function Restart-Sightline {
  Stop-Sightline
  Start-Sleep -Seconds 2
  Start-Sightline
}

function Get-ScriptHash {
  try {
    return (Get-FileHash -Path $ScriptPath -Algorithm SHA256).Hash
  } catch {
    return $null
  }
}

function Sync-Source {
  Write-Log 'Checking GitHub for updates.'
  $fetch = Invoke-GitWithTimeout -Arguments @('fetch', '--quiet', 'origin') -TimeoutSeconds 45
  if ($fetch.TimedOut) { throw 'git fetch timed out after 45 seconds. Check the network connection to GitHub.' }
  if ($fetch.ExitCode -ne 0) {
    $detail = ((($fetch.Error + "`n" + $fetch.Output) -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -Last 1)
    if (-not $detail) { $detail = "Exit code $($fetch.ExitCode)." }
    throw "git fetch failed. $detail"
  }
  $head = (& git -C $Root rev-parse HEAD | Out-String).Trim()
  $remote = (& git -C $Root rev-parse 'origin/main' | Out-String).Trim()
  if ($head -ne $remote) {
    $null = Repair-PackageJsonForPull
    $pull = Invoke-GitWithTimeout -Arguments @('pull', '--ff-only', '--quiet') -TimeoutSeconds 60
    if ($pull.TimedOut) { throw 'git pull timed out after 60 seconds. Check the network connection to GitHub.' }
    if ($pull.ExitCode -ne 0) { throw 'git pull failed. Check for local file changes on the laptop.' }
    Write-Log "Pulled commit $remote."
    return $true
  }
  return $false
}

function Ensure-Built {
  $head = (& git -C $Root rev-parse HEAD | Out-String).Trim()
  $built = ''
  if (Test-Path $BuiltFile) {
    $built = (Get-Content -Path $BuiltFile -Raw -ErrorAction SilentlyContinue | Out-String).Trim()
  }
  $distIndex = Join-Path $Root 'dist\index.html'
  if ($built -eq $head -and (Test-Path $distIndex) -and (Test-Path (Join-Path $Root 'node_modules'))) {
    return $false
  }

  $npm = Get-Npm
  Write-Log "Installing packages and building commit $head. This can take a minute."
  & $npm ci --no-audit --no-fund *> $BuildLog
  if ($LASTEXITCODE -ne 0) { throw "npm ci failed with exit code $LASTEXITCODE. See logs\build.log." }
  & $npm run build *>> $BuildLog
  if ($LASTEXITCODE -ne 0) { throw "npm run build failed with exit code $LASTEXITCODE. See logs\build.log." }
  Set-Content -Path $BuiltFile -Value $head -Encoding ascii
  Write-Log "Build finished for commit $head."
  return $true
}

$ScriptHash = Get-ScriptHash
Write-Log "Updater started. Port $Port. Check interval $IntervalSeconds seconds."

while ($true) {
  Limit-Log
  $rebuilt = $false
  $buildFailed = $false

  if (Test-Path (Join-Path $Root '.git')) {
    $pulled = $false
    try {
      $pulled = Sync-Source
    } catch {
      Write-Log "Update check failed: $($_.Exception.Message)"
    }
    if ($pulled) {
      $nextHash = Get-ScriptHash
      if ($nextHash -and $nextHash -ne $ScriptHash) {
        Write-Log 'Updater script changed in the new commit. Reloading it.'
        $global:SightlineUpdaterReload = $true
        break
      }
    }
    try {
      $rebuilt = Ensure-Built
    } catch {
      $buildFailed = $true
      Write-Log "Build failed: $($_.Exception.Message)"
    }
  }

  try {
    $healthy = Test-Sightline
    if ($buildFailed) {
      if (-not $healthy) {
        Write-Log 'Sightline is not running, and the build failed. Skipping start until the build succeeds.'
      }
    } elseif ($rebuilt -or -not $healthy) {
      Restart-Sightline
    }
  } catch {
    Write-Log "Start failed: $($_.Exception.Message)"
  }

  Start-Sleep -Seconds $IntervalSeconds
}

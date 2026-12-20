$ErrorActionPreference = 'Stop'

$Token = '__SIGHTLINE_TOKEN__'
$BaseUrl = '__SIGHTLINE_CALLBACK_BASE__'
$WorkDir = '__SIGHTLINE_WORK_DIR__'
$Shell = '__SIGHTLINE_SHELL__'
$CommandBase64 = '__SIGHTLINE_COMMAND_BASE64__'
$TimeoutMs = __SIGHTLINE_TIMEOUT_MS__
$ResultUrl = "$BaseUrl/api/windows-command/$Token/result"
$MaxOutputChars = 65536

function Limit-Text {
  param([string]$Text)
  if ($null -eq $Text) { return '' }
  if ($Text.Length -le $MaxOutputChars) { return $Text }
  return $Text.Substring(0, $MaxOutputChars) + "`n[output truncated]"
}

function Send-AgentResult {
  param(
    [bool]$Ok,
    $ExitCode,
    [string]$StdOut,
    [string]$StdErr,
    [bool]$TimedOut,
    [long]$DurationMs,
    [string]$ErrorMessage
  )
  $body = @{
    ok = $Ok
    shell = $Shell
    exitCode = $ExitCode
    stdout = $StdOut
    stderr = $StdErr
    timedOut = $TimedOut
    durationMs = $DurationMs
    error = $ErrorMessage
  } | ConvertTo-Json -Compress
  try {
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    Invoke-RestMethod -Uri $ResultUrl -Method Post -ContentType 'application/json; charset=utf-8' -Body $bytes -TimeoutSec 20 -UseBasicParsing | Out-Null
  } catch {
  }
}

$process = $null
$stopwatch = [Diagnostics.Stopwatch]::StartNew()
try {
  $commandText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($CommandBase64))
  $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  if (-not (Test-Path $psExe)) { $psExe = 'powershell.exe' }
  $cmdExe = $env:ComSpec
  if (-not $cmdExe) { $cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe' }

  $psi = New-Object Diagnostics.ProcessStartInfo
  if ($Shell -eq 'cmd') {
    $payloadPath = Join-Path $WorkDir 'command.cmd'
    $codePage = [Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage
    $batchText = "@echo off`r`n" + $commandText.Replace("`r`n", "`n").Replace("`n", "`r`n")
    [IO.File]::WriteAllText($payloadPath, $batchText, [Text.Encoding]::GetEncoding($codePage))
    $psi.FileName = $cmdExe
    $psi.Arguments = '/d /s /c "' + $payloadPath + '"'
  } elseif ($Shell -eq 'powershell') {
    $payloadPath = Join-Path $WorkDir 'command.ps1'
    [IO.File]::WriteAllText($payloadPath, $commandText, (New-Object Text.UTF8Encoding($true)))
    $psi.FileName = $psExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $payloadPath + '"'
  } else {
    throw "Unsupported shell: $Shell"
  }

  $outputEncoding = [Text.Encoding]::Default
  try { $outputEncoding = [Console]::OutputEncoding } catch { }
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = $outputEncoding
  $psi.StandardErrorEncoding = $outputEncoding
  $psi.WorkingDirectory = $WorkDir

  $process = New-Object Diagnostics.Process
  $process.StartInfo = $psi
  [void]$process.Start()
  try { $process.StandardInput.Close() } catch { }
  $stdoutTask = $process.StandardOutput.ReadToEndAsync()
  $stderrTask = $process.StandardError.ReadToEndAsync()

  $timedOut = $false
  $finished = $process.WaitForExit([int]$TimeoutMs)
  if (-not $finished) {
    $timedOut = $true
    try {
      $killInfo = New-Object Diagnostics.ProcessStartInfo
      $killInfo.FileName = Join-Path $env:SystemRoot 'System32\taskkill.exe'
      $killInfo.Arguments = '/PID ' + $process.Id + ' /T /F'
      $killInfo.UseShellExecute = $false
      $killInfo.CreateNoWindow = $true
      $killer = [Diagnostics.Process]::Start($killInfo)
      if ($killer) { [void]$killer.WaitForExit(5000) }
    } catch { }
    try { if (-not $process.HasExited) { $process.Kill() } } catch { }
    try { [void]$process.WaitForExit(5000) } catch { }
  } else {
    $process.WaitForExit()
  }

  $stdout = ''
  $stderr = ''
  try { $stdout = Limit-Text ($stdoutTask.GetAwaiter().GetResult()) } catch { }
  try { $stderr = Limit-Text ($stderrTask.GetAwaiter().GetResult()) } catch { }
  $exitCode = $null
  if (-not $timedOut) { $exitCode = $process.ExitCode }
  $stopwatch.Stop()
  Send-AgentResult -Ok $true -ExitCode $exitCode -StdOut $stdout -StdErr $stderr -TimedOut $timedOut -DurationMs ([long]$stopwatch.ElapsedMilliseconds) -ErrorMessage ''
} catch {
  $stopwatch.Stop()
  Send-AgentResult -Ok $false -ExitCode $null -StdOut '' -StdErr '' -TimedOut $false -DurationMs ([long]$stopwatch.ElapsedMilliseconds) -ErrorMessage $_.Exception.Message
} finally {
  try { if ($process) { $process.Dispose() } } catch { }
  try {
    Remove-Item -LiteralPath (Join-Path $WorkDir 'command.ps1'), (Join-Path $WorkDir 'command.cmd') -Force -ErrorAction SilentlyContinue
  } catch { }
}

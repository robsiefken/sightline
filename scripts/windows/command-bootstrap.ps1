$ErrorActionPreference = 'Stop'

$Token = '__SIGHTLINE_TOKEN__'
$BaseUrl = '__SIGHTLINE_CALLBACK_BASE__'
$WorkDir = '__SIGHTLINE_WORK_DIR__'
$AgentUrl = "$BaseUrl/api/windows-command/$Token/agent.ps1"
$ResultUrl = "$BaseUrl/api/windows-command/$Token/result"

function Send-DeployError {
  param([string]$Message)
  try {
    $body = @{ ok = $false; data = $null; error = "Command agent deployment failed: $Message" } | ConvertTo-Json -Compress
    Invoke-RestMethod -Uri $ResultUrl -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 10 -UseBasicParsing | Out-Null
  } catch {
  }
}

try {
  New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
  $agentPath = Join-Path $WorkDir 'agent.ps1'
  Invoke-WebRequest -Uri $AgentUrl -OutFile $agentPath -UseBasicParsing -TimeoutSec 20

  $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  if (-not (Test-Path $psExe)) { $psExe = 'powershell.exe' }
  & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $agentPath
} catch {
  Send-DeployError -Message $_.Exception.Message
} finally {
  try {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
  } catch {
  }
}

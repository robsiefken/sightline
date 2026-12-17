$ErrorActionPreference = 'Stop'

$Token = '__SIGHTLINE_TOKEN__'
$BaseUrl = '__SIGHTLINE_CALLBACK_BASE__'
$ServiceName = '__SIGHTLINE_SERVICE_NAME__'
$WorkDir = '__SIGHTLINE_WORK_DIR__'
$ResultUrl = "$BaseUrl/api/windows-scanner/$Token/result"

function Send-DeployError {
  param([string]$Message)
  try {
    $body = @{ ok = $false; data = $null; error = "Scanner deployment failed: $Message" } | ConvertTo-Json -Compress
    Invoke-RestMethod -Uri $ResultUrl -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 10 -UseBasicParsing | Out-Null
  } catch {
  }
}

try {
  New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
  $scannerPath = Join-Path $WorkDir 'scanner.ps1'
  $serviceSource = Join-Path $WorkDir 'scanner-service.cs'
  $serviceExe = Join-Path $WorkDir 'scanner-service.exe'
  Invoke-WebRequest -Uri "$BaseUrl/api/windows-scanner/$Token/scanner.ps1" -OutFile $scannerPath -UseBasicParsing -TimeoutSec 20
  Invoke-WebRequest -Uri "$BaseUrl/api/windows-scanner/$Token/service.cs" -OutFile $serviceSource -UseBasicParsing -TimeoutSec 20

  $compiled = $false
  $frameworkRoot = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
  if (-not (Test-Path $frameworkRoot)) {
    $frameworkRoot = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319'
  }
  $csc = Join-Path $frameworkRoot 'csc.exe'
  if (Test-Path $csc) {
    & $csc /nologo /target:winexe "/out:$serviceExe" /reference:System.ServiceProcess.dll $serviceSource | Out-Null
    if ($LASTEXITCODE -eq 0 -and (Test-Path $serviceExe)) {
      $compiled = $true
    }
  }
  if (-not $compiled) {
    try {
      Add-Type -TypeDefinition ([System.IO.File]::ReadAllText($serviceSource)) -ReferencedAssemblies 'System.ServiceProcess' -OutputAssembly $serviceExe -OutputType WindowsApplication -ErrorAction Stop
      $compiled = Test-Path $serviceExe
    } catch {
      $compiled = $false
    }
  }
  if (-not $compiled) {
    throw 'Could not compile the temporary scanner service host.'
  }

  $binPath = '"' + $serviceExe + '" "' + $ServiceName + '" "' + $scannerPath + '"'
  New-Service -Name $ServiceName -BinaryPathName $binPath -StartupType Manual -DisplayName 'Sightline temporary scanner' -ErrorAction Stop | Out-Null
  Start-Service -Name $ServiceName -ErrorAction Stop
  [pscustomobject]@{ ok = $true; serviceName = $ServiceName; workDir = $WorkDir } | ConvertTo-Json -Compress
} catch {
  $message = $_.Exception.Message
  Send-DeployError -Message $message
  try {
    & sc.exe delete $ServiceName 2>$null | Out-Null
  } catch {
  }
  try {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
  } catch {
  }
  throw
}

$ErrorActionPreference = 'Stop'

# Load Get-PendingRestart from scanner.ps1 without running the scanner service body.
$scannerPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts\windows\scanner.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scannerPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors -and $parseErrors.Count -gt 0) {
  throw "Could not parse scanner.ps1: $($parseErrors[0].Message)"
}
$functionAst = $ast.Find({
  param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-PendingRestart'
}, $true)
if (-not $functionAst) {
  throw 'Get-PendingRestart was not found in scanner.ps1.'
}
$null = Invoke-Expression $functionAst.Extent.Text

$windowsUpdateKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$servicingKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$joinDomainKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\JoinDomain'
$avoidSpnKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\AvoidSpnSet'

$script:MockState = @{
  Keys = @{}
  ActiveComputerName = 'SIGHTLINE-TEST'
  PendingComputerName = 'SIGHTLINE-TEST'
  PendingFileRenameOperations = @()
  PendingFileRenameOperations2 = @()
}

function Set-MockState {
  param(
    [string[]]$ExistingKeys = @(),
    [string]$ActiveComputerName = 'SIGHTLINE-TEST',
    [string]$PendingComputerName = 'SIGHTLINE-TEST',
    [string[]]$PendingFileRenameOperations = @(),
    [string[]]$PendingFileRenameOperations2 = @()
  )
  $keys = @{}
  foreach ($key in @($ExistingKeys)) {
    if ($key) { $keys[$key] = $true }
  }
  $script:MockState = @{
    Keys = $keys
    ActiveComputerName = $ActiveComputerName
    PendingComputerName = $PendingComputerName
    PendingFileRenameOperations = @($PendingFileRenameOperations)
    PendingFileRenameOperations2 = @($PendingFileRenameOperations2)
  }
}

function Test-Path {
  [CmdletBinding()]
  param(
    [Parameter(Position = 0, ValueFromPipeline = $true)]
    [string[]]$Path,
    [string]$LiteralPath
  )
  process {
    $targets = if ($LiteralPath) { @($LiteralPath) } else { @($Path) }
    foreach ($target in $targets) {
      if ($script:MockState.Keys.ContainsKey([string]$target)) { return $true }
    }
    return $false
  }
}

function Get-ItemProperty {
  [CmdletBinding()]
  param(
    [string]$LiteralPath,
    [string]$Path,
    [string]$Name
  )
  $target = if ($LiteralPath) { $LiteralPath } else { $Path }
  if ($target -match '\\ComputerName\\ActiveComputerName$') {
    return [pscustomobject]@{ ComputerName = $script:MockState.ActiveComputerName }
  }
  if ($target -match '\\ComputerName\\ComputerName$') {
    return [pscustomobject]@{ ComputerName = $script:MockState.PendingComputerName }
  }
  if ($target -match '\\Session Manager$') {
    return [pscustomobject]@{
      PendingFileRenameOperations = @($script:MockState.PendingFileRenameOperations)
      PendingFileRenameOperations2 = @($script:MockState.PendingFileRenameOperations2)
    }
  }
  return $null
}

$script:Checks = 0
function Assert-Equal {
  param($Actual, $Expected, [string]$Message)
  $script:Checks += 1
  if ($Actual -ne $Expected) {
    throw "FAIL: $Message. Expected [$Expected], got [$Actual]."
  }
}

function Assert-List {
  param($Actual, [string[]]$Expected, [string]$Message)
  $script:Checks += 1
  $actualList = @($Actual)
  $expectedList = @($Expected)
  if (($actualList -join '|') -ne ($expectedList -join '|')) {
    throw "FAIL: $Message. Expected [$($expectedList -join ', ')], got [$($actualList -join ', ')]."
  }
}

function Assert-True {
  param([bool]$Condition, [string]$Message)
  $script:Checks += 1
  if (-not $Condition) {
    throw "FAIL: $Message"
  }
}

function Assert-PendingRestart {
  param(
    [string]$Name,
    [bool]$ExpectedPending,
    $ExpectedLevel,
    [string[]]$ExpectedRequired,
    [string[]]$ExpectedOptional
  )
  $result = Get-PendingRestart
  Assert-Equal $result.pending $ExpectedPending "$Name pending flag"
  Assert-Equal $result.level $ExpectedLevel "$Name level"
  Assert-List $result.requiredReasons $ExpectedRequired "$Name required reasons"
  Assert-List $result.optionalReasons $ExpectedOptional "$Name optional reasons"
  Assert-List $result.reasons @($ExpectedRequired + $ExpectedOptional) "$Name combined reasons"
  Assert-True ($result.collectedAt -match '^\d{4}-\d{2}-\d{2}T') "$Name collectedAt timestamp"
}

try {
  Set-MockState
  Assert-PendingRestart 'No restart needed' $false $null @() @()

  Set-MockState -PendingFileRenameOperations @('\??\C:\Temp\sightline-test.tmp', '')
  Assert-PendingRestart 'Optional file rename' $true 'optional' @() @('File changes are waiting for a restart')

  Set-MockState -PendingFileRenameOperations2 @('\??\C:\Temp\sightline-second.tmp')
  Assert-PendingRestart 'Optional second file rename' $true 'optional' @() @('File changes are waiting for a restart')

  Set-MockState -PendingFileRenameOperations @('\??\C:\Temp\first.tmp') -PendingFileRenameOperations2 @('\??\C:\Temp\second.tmp')
  Assert-PendingRestart 'Optional duplicate reason' $true 'optional' @() @('File changes are waiting for a restart')

  Set-MockState -ExistingKeys @($windowsUpdateKey)
  Assert-PendingRestart 'Required Windows Update' $true 'required' @('Windows Update needs a restart') @()

  Set-MockState -ExistingKeys @($servicingKey)
  Assert-PendingRestart 'Required Windows servicing' $true 'required' @('Windows servicing needs a restart') @()

  Set-MockState -ActiveComputerName 'SIGHTLINE-OLD' -PendingComputerName 'SIGHTLINE-NEW'
  Assert-PendingRestart 'Required computer name change' $true 'required' @('Computer name change needs a restart') @()

  Set-MockState -ExistingKeys @($joinDomainKey)
  Assert-PendingRestart 'Required domain join' $true 'required' @('Domain join needs a restart') @()

  Set-MockState -ExistingKeys @($avoidSpnKey)
  Assert-PendingRestart 'Required domain join SPN flag' $true 'required' @('Domain join needs a restart') @()

  Set-MockState -ExistingKeys @($windowsUpdateKey, $servicingKey, $joinDomainKey) -ActiveComputerName 'SIGHTLINE-OLD' -PendingComputerName 'SIGHTLINE-NEW' -PendingFileRenameOperations @('\??\C:\Temp\mixed.tmp')
  Assert-PendingRestart 'Required overrides optional' $true 'required' @(
    'Windows Update needs a restart',
    'Windows servicing needs a restart',
    'Computer name change needs a restart',
    'Domain join needs a restart'
  ) @('File changes are waiting for a restart')

  Write-Host "OK: Get-PendingRestart passed $script:Checks checks for required and optional restart classification."
  Write-Host 'Windows pending restart test passed.'
} catch {
  Write-Host "FAIL: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}

$ErrorActionPreference = 'Stop'

# Load Get-PendingRestart from server/collectors/wmi.ts without running the WMI query body.
$helperPath = Join-Path $PSScriptRoot 'wmi-pending-restart-script.mjs'
$functionText = & node $helperPath
if ($LASTEXITCODE -ne 0 -or -not $functionText) {
  throw 'Could not render Get-PendingRestart from server/collectors/wmi.ts.'
}
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput(($functionText -join "`n"), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors -and $parseErrors.Count -gt 0) {
  throw "Could not parse rendered Get-PendingRestart: $($parseErrors[0].Message)"
}
$functionAst = $ast.Find({
  param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-PendingRestart'
}, $true)
if (-not $functionAst) {
  throw 'Get-PendingRestart was not found in the rendered WMI query.'
}
$null = Invoke-Expression $functionAst.Extent.Text

$windowsUpdateKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$servicingKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$activeComputerNamePath = 'SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName'
$pendingComputerNamePath = 'SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName'
$netlogonPath = 'SYSTEM\CurrentControlSet\Services\Netlogon'
$sessionManagerPath = 'SYSTEM\CurrentControlSet\Control\Session Manager'

$script:MockSession = [pscustomobject]@{ ComputerName = 'WIN-REMOTE-01' }
$script:MockState = @{}
$script:RemoteCalls = 0
$script:UnexpectedCalls = 0

function Set-MockState {
  param(
    [string[]]$ExistingKeys = @(),
    [string]$ActiveComputerName = 'SIGHTLINE-REMOTE',
    [string]$PendingComputerName = 'SIGHTLINE-REMOTE',
    [string[]]$PendingFileRenameOperations = @(),
    [string[]]$PendingFileRenameOperations2 = @(),
    [string[]]$NetlogonSubKeys = @()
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
    NetlogonSubKeys = @($NetlogonSubKeys)
  }
  $script:RemoteCalls = 0
  $script:UnexpectedCalls = 0
}

function Invoke-CimMethod {
  [CmdletBinding()]
  param(
    $CimSession,
    [string]$Namespace,
    [string]$ClassName,
    [string]$MethodName,
    [hashtable]$Arguments
  )
  $script:RemoteCalls += 1
  if ($null -eq $CimSession -or -not $CimSession.ComputerName -or $CimSession.ComputerName -ne $script:MockSession.ComputerName) {
    $script:UnexpectedCalls += 1
    throw 'Remote pending restart check did not use the supplied CIM session.'
  }
  if ($Namespace -ne 'root/default' -or $ClassName -ne 'StdRegProv') {
    $script:UnexpectedCalls += 1
    throw "Unexpected WMI call: $Namespace/$ClassName."
  }
  if ([uint32]$Arguments.hDefKey -ne [uint32]2147483650) {
    $script:UnexpectedCalls += 1
    throw 'Expected the HKLM registry hive.'
  }
  $path = [string]$Arguments.sSubKeyName
  $valueName = [string]$Arguments.sValueName
  switch ($MethodName) {
    'EnumKey' {
      if ($path -eq $netlogonPath) {
        return [pscustomobject]@{ ReturnValue = [uint32]0; sNames = @($script:MockState['NetlogonSubKeys']) }
      }
      if ($script:MockState['Keys'].ContainsKey($path)) {
        return [pscustomobject]@{ ReturnValue = [uint32]0; sNames = @() }
      }
      return [pscustomobject]@{ ReturnValue = [uint32]2; sNames = @() }
    }
    'GetStringValue' {
      if ($path -eq $activeComputerNamePath -and $valueName -eq 'ComputerName') {
        return [pscustomobject]@{ ReturnValue = [uint32]0; sValue = $script:MockState['ActiveComputerName'] }
      }
      if ($path -eq $pendingComputerNamePath -and $valueName -eq 'ComputerName') {
        return [pscustomobject]@{ ReturnValue = [uint32]0; sValue = $script:MockState['PendingComputerName'] }
      }
      return [pscustomobject]@{ ReturnValue = [uint32]2; sValue = $null }
    }
    'GetMultiStringValue' {
      if ($path -eq $sessionManagerPath -and $valueName -eq 'PendingFileRenameOperations') {
        if (@($script:MockState['PendingFileRenameOperations'] | Where-Object { $_ }).Count -gt 0) {
          return [pscustomobject]@{ ReturnValue = [uint32]0; sValue = @($script:MockState['PendingFileRenameOperations']) }
        }
        return [pscustomobject]@{ ReturnValue = [uint32]2; sValue = $null }
      }
      if ($path -eq $sessionManagerPath -and $valueName -eq 'PendingFileRenameOperations2') {
        if (@($script:MockState['PendingFileRenameOperations2'] | Where-Object { $_ }).Count -gt 0) {
          return [pscustomobject]@{ ReturnValue = [uint32]0; sValue = @($script:MockState['PendingFileRenameOperations2']) }
        }
        return [pscustomobject]@{ ReturnValue = [uint32]2; sValue = $null }
      }
      return [pscustomobject]@{ ReturnValue = [uint32]2; sValue = $null }
    }
    default {
      $script:UnexpectedCalls += 1
      throw "Unexpected WMI method: $MethodName."
    }
  }
}

function Test-Path {
  [CmdletBinding()]
  param(
    [Parameter(Position = 0)]
    [string[]]$Path,
    [string]$LiteralPath
  )
  $script:UnexpectedCalls += 1
  throw 'Remote pending restart check fell back to local Test-Path.'
}

function Get-ItemProperty {
  [CmdletBinding()]
  param(
    [string]$LiteralPath,
    [string]$Path,
    [string]$Name
  )
  $script:UnexpectedCalls += 1
  throw 'Remote pending restart check fell back to local Get-ItemProperty.'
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
  $result = Get-PendingRestart -Session $script:MockSession
  Assert-Equal $result.pending $ExpectedPending "$Name pending flag"
  Assert-Equal $result.level $ExpectedLevel "$Name level"
  Assert-List $result.requiredReasons $ExpectedRequired "$Name required reasons"
  Assert-List $result.optionalReasons $ExpectedOptional "$Name optional reasons"
  Assert-List $result.reasons @($ExpectedRequired + $ExpectedOptional) "$Name combined reasons"
  Assert-True ($result.collectedAt -match '^\d{4}-\d{2}-\d{2}T') "$Name collectedAt timestamp"
  Assert-True ($script:RemoteCalls -gt 0) "$Name used remote Invoke-CimMethod calls"
  Assert-Equal $script:UnexpectedCalls 0 "$Name used no unexpected WMI or local registry calls"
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

  Set-MockState -NetlogonSubKeys @('JoinDomain')
  Assert-PendingRestart 'Required domain join' $true 'required' @('Domain join needs a restart') @()

  Set-MockState -NetlogonSubKeys @('AvoidSpnSet')
  Assert-PendingRestart 'Required domain join SPN flag' $true 'required' @('Domain join needs a restart') @()

  Set-MockState -ExistingKeys @($windowsUpdateKey, $servicingKey) -ActiveComputerName 'SIGHTLINE-OLD' -PendingComputerName 'SIGHTLINE-NEW' -PendingFileRenameOperations @('\??\C:\Temp\mixed.tmp') -NetlogonSubKeys @('JoinDomain')
  Assert-PendingRestart 'Required overrides optional' $true 'required' @(
    'Windows Update needs a restart',
    'Windows servicing needs a restart',
    'Computer name change needs a restart',
    'Domain join needs a restart'
  ) @('File changes are waiting for a restart')

  Write-Host "OK: remote WMI Get-PendingRestart passed $script:Checks checks for required and optional restart classification."
  Write-Host 'Windows remote WMI pending restart test passed.'
} catch {
  Write-Host "FAIL: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}

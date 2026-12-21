$ErrorActionPreference = 'Stop'

$Token = '__SIGHTLINE_TOKEN__'
$CallbackBase = '__SIGHTLINE_CALLBACK_BASE__'
$ServiceName = '__SIGHTLINE_SERVICE_NAME__'
$WorkDir = '__SIGHTLINE_WORK_DIR__'
$ResultUrl = "$CallbackBase/api/windows-scanner/$Token/result"

function Send-ScannerResult {
  param(
    [bool]$Ok,
    $Data,
    [string]$ErrorMessage
  )
  $body = @{ ok = $Ok; data = $Data; error = $ErrorMessage } | ConvertTo-Json -Compress -Depth 8
  try {
    Invoke-RestMethod -Uri $ResultUrl -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 20 -UseBasicParsing | Out-Null
  } catch {
  }
}

function Get-InstalledAppList {
  $paths = @(
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
  )
  $seen = @{}
  $apps = @()
  foreach ($path in $paths) {
    $items = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
    foreach ($item in $items) {
      $name = ([string]$item.DisplayName).Trim()
      if (-not $name) { continue }
      if ([int]$item.SystemComponent -eq 1) { continue }
      if ($item.ParentKeyName) { continue }
      $version = ([string]$item.DisplayVersion).Trim()
      $publisher = ([string]$item.Publisher).Trim()
      $installDate = ([string]$item.InstallDate).Trim()
      $key = $name.ToLower() + '|' + $version.ToLower() + '|' + $publisher.ToLower()
      if ($seen.ContainsKey($key)) { continue }
      $seen[$key] = $true
      $apps += [pscustomobject]@{
        name = $name
        version = $(if ($version) { $version } else { $null })
        publisher = $(if ($publisher) { $publisher } else { $null })
        installDate = $(if ($installDate) { $installDate } else { $null })
      }
    }
  }
  return @($apps | Sort-Object -Property name)
}

function Get-IpConfigurations {
  $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" -ErrorAction SilentlyContinue)
  $configs = @()
  foreach ($adapter in $adapters) {
    $addresses = @($adapter.IPAddress)
    $subnets = @($adapter.IPSubnet)
    $gateway = @($adapter.DefaultIPGateway | Where-Object { $_ }) | Select-Object -First 1
    $mac = ([string]$adapter.MACAddress).Trim()
    $interface = ([string]$adapter.Description).Trim()
    for ($i = 0; $i -lt $addresses.Count; $i++) {
      $address = ([string]$addresses[$i]).Trim()
      if ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { continue }
      $subnet = ''
      if ($i -lt $subnets.Count) { $subnet = ([string]$subnets[$i]).Trim() }
      $configs += [pscustomobject]@{
        ip = $address
        subnet = $(if ($subnet) { $subnet } else { $null })
        gateway = $(if ($gateway) { [string]$gateway } else { $null })
        mac = $(if ($mac) { $mac } else { $null })
        interface = $(if ($interface) { $interface } else { $null })
      }
    }
  }
  return @($configs | Sort-Object -Property ip)
}

function Get-MemoryModules {
  $array = @(Get-CimInstance -ClassName Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue)
  $chips = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction SilentlyContinue)
  $modules = @()
  $totalSlots = 0
  foreach ($item in $array) {
    $count = 0
    try { $count = [int]$item.MemoryDevices } catch { $count = 0 }
    if ($count -gt 0 -and $count -le 256) { $totalSlots += $count }
  }
  $index = 0
  foreach ($chip in $chips) {
    $index += 1
    $capacityBytes = 0
    try { $capacityBytes = [double]$chip.Capacity } catch { $capacityBytes = 0 }
    $slot = ([string]$chip.DeviceLocator).Trim()
    if (-not $slot) { $slot = ([string]$chip.BankLabel).Trim() }
    if (-not $slot) { $slot = "Slot $index" }
    $inUse = $capacityBytes -gt 0
    $capacityGb = $null
    if ($inUse) { $capacityGb = [math]::Round($capacityBytes / 1GB, 1) }
    $modules += [pscustomobject]@{
      slot = $slot
      capacityGb = $capacityGb
      inUse = $inUse
    }
  }
  if ($totalSlots -gt $modules.Count) {
    for ($i = $modules.Count + 1; $i -le $totalSlots; $i++) {
      $modules += [pscustomobject]@{
        slot = "Slot $i"
        capacityGb = $null
        inUse = $false
      }
    }
  }
  return @($modules)
}

function Get-WindowsShares {
  $items = @(Get-CimInstance -ClassName Win32_Share -ErrorAction SilentlyContinue)
  $shares = @()
  foreach ($item in $items) {
    $name = ([string]$item.Name).Trim()
    if (-not $name) { continue }
    $path = ([string]$item.Path).Trim()
    $description = ([string]$item.Description).Trim()
    $shareType = 0
    try { $shareType = [int]$item.Type } catch { $shareType = 0 }
    $shares += [pscustomobject]@{
      name = $name
      path = $(if ($path) { $path } else { $null })
      description = $(if ($description) { $description } else { $null })
      type = $shareType
    }
  }
  return @($shares)
}

function Get-InstalledPrinters {
  $items = @(Get-CimInstance -ClassName Win32_Printer -ErrorAction SilentlyContinue)
  $printers = @()
  foreach ($item in $items) {
    $name = ([string]$item.Name).Trim()
    if (-not $name) { continue }
    $port = ([string]$item.PortName).Trim()
    $driver = ([string]$item.DriverName).Trim()
    $shareName = ([string]$item.ShareName).Trim()
    $isNetwork = $false
    try {
      if ($item.Network -eq $true) { $isNetwork = $true }
      elseif ($item.Local -eq $false) { $isNetwork = $true }
    } catch { }
    if (-not $isNetwork) {
      if ($port.StartsWith('\') -or $port -match '^(IP_|WSD-|TCPPORT|Standard TCP/IP)') { $isNetwork = $true }
    }
    $isShared = $false
    try { if ($item.Shared -eq $true) { $isShared = $true } } catch { }
    $isDefault = $false
    try { if ($item.Default -eq $true) { $isDefault = $true } } catch { }
    $status = $null
    try {
      switch ([int]$item.PrinterStatus) {
        1 { $status = 'Other' }
        2 { $status = 'Unknown' }
        3 { $status = 'Idle' }
        4 { $status = 'Printing' }
        5 { $status = 'Warmup' }
        6 { $status = 'Stopped' }
        7 { $status = 'Offline' }
      }
    } catch { }
    if ($item.WorkOffline -eq $true) { $status = 'Offline' }
    $printers += [pscustomobject]@{
      name = $name
      kind = $(if ($isNetwork) { 'network' } else { 'local' })
      port = $(if ($port) { $port } else { $null })
      driver = $(if ($driver) { $driver } else { $null })
      shared = $isShared
      shareName = $(if ($shareName) { $shareName } else { $null })
      default = $isDefault
      status = $status
    }
  }
  return @($printers)
}

function Get-PendingRestart {
  $requiredReasons = @()
  $optionalReasons = @()
  try {
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
      $requiredReasons += 'Windows Update needs a restart'
    }
  } catch { }
  try {
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
      $requiredReasons += 'Windows servicing needs a restart'
    }
  } catch { }
  try {
    $activeName = ([string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -Name 'ComputerName' -ErrorAction SilentlyContinue).ComputerName).Trim()
    $pendingName = ([string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -Name 'ComputerName' -ErrorAction SilentlyContinue).ComputerName).Trim()
    if ($activeName -and $pendingName -and $activeName -ne $pendingName) {
      $requiredReasons += 'Computer name change needs a restart'
    }
  } catch { }
  try {
    if ((Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\JoinDomain') -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\AvoidSpnSet')) {
      $requiredReasons += 'Domain join needs a restart'
    }
  } catch { }
  try {
    $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
    $pendingOps = @($sm.PendingFileRenameOperations) + @($sm.PendingFileRenameOperations2)
    if (@($pendingOps | Where-Object { $_ }).Count -gt 0) {
      $optionalReasons += 'File changes are waiting for a restart'
    }
  } catch { }
  $requiredReasons = @($requiredReasons | Select-Object -Unique)
  $optionalReasons = @($optionalReasons | Select-Object -Unique)
  $reasons = @($requiredReasons + $optionalReasons)
  $pending = $reasons.Count -gt 0
  $level = $null
  if ($requiredReasons.Count -gt 0) { $level = 'required' } elseif ($optionalReasons.Count -gt 0) { $level = 'optional' }
  return [pscustomobject]@{
    pending = $pending
    level = $level
    reasons = $reasons
    requiredReasons = $requiredReasons
    optionalReasons = $optionalReasons
    collectedAt = [DateTime]::UtcNow.ToString('o')
  }
}

function Invoke-LocalScan {
  $os = Get-CimInstance -ClassName Win32_OperatingSystem
  $cs = Get-CimInstance -ClassName Win32_ComputerSystem
  $bios = Get-CimInstance -ClassName Win32_BIOS
  $enclosure = Get-CimInstance -ClassName Win32_SystemEnclosure | Select-Object -First 1
  $cpu = Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1
  $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=3"
  $nic = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | Select-Object -First 1
  $ipConfigurations = @(Get-IpConfigurations)
  $memoryModules = @(Get-MemoryModules)
  $shares = @(Get-WindowsShares)
  $printers = @(Get-InstalledPrinters)
  return [pscustomobject]@{
    hostname = $cs.Name
    manufacturer = $cs.Manufacturer
    model = $cs.Model
    serial = $bios.SerialNumber
    chassisTypes = @($enclosure.ChassisTypes)
    os = $os.Caption
    osVersion = $os.Version
    loggedOnUser = $cs.UserName
    lastBoot = $os.LastBootUpTime
    cpu = $cpu.Name
    cores = $cs.NumberOfLogicalProcessors
    memoryBytes = $cs.TotalPhysicalMemory
    diskBytes = (($disk | Measure-Object -Property Size -Sum).Sum)
    mac = $nic.MACAddress
    ipAddresses = @($nic.IPAddress)
    ipConfigurations = $ipConfigurations
    memoryModules = $memoryModules
    shares = $shares
    printers = $printers
    pendingRestart = Get-PendingRestart
    installedApps = @(Get-InstalledAppList)
  }
}

$exitCode = 0
try {
  $scanData = Invoke-LocalScan
  Send-ScannerResult -Ok $true -Data $scanData -ErrorMessage ''
} catch {
  $exitCode = 1
  Send-ScannerResult -Ok $false -Data $null -ErrorMessage $_.Exception.Message
} finally {
  try {
    & sc.exe delete $ServiceName 2>$null | Out-Null
  } catch {
  }
  try {
    $safeWorkDir = $WorkDir.Replace("'", "''")
    $cleanupScript = @(
      'Start-Sleep -Seconds 2',
      'for ($i = 0; $i -lt 30; $i++) {',
      "  if (-not (Test-Path -LiteralPath '$safeWorkDir')) { break }",
      "  Remove-Item -LiteralPath '$safeWorkDir' -Recurse -Force -ErrorAction SilentlyContinue",
      '  Start-Sleep -Milliseconds 500',
      '}'
    ) -join "`n"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cleanupScript))
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path $psExe)) { $psExe = 'powershell.exe' }
    Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-WindowStyle', 'Hidden', '-EncodedCommand', $encoded) -WindowStyle Hidden | Out-Null
  } catch {
  }
}

exit $exitCode

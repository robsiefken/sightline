import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AssetInput, AssetType, InstalledApp, InstalledPrinter, IpConfiguration, MemoryModule, PendingRestart, PendingRestartLevel, WindowsPowerAction, WindowsShare, WmiRuntime } from '../../shared/types';

export interface WmiConfig {
  username: string;
  password: string;
  domain?: string;
  timeoutMs?: number;
}

export interface WmiFact extends AssetInput {
  hostname: string;
  ip: string;
  type: AssetType;
}

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const IMPACKET_VENV_BIN = path.join(PROJECT_ROOT, '.sightline', 'impacket-venv', 'bin');
const IMPACKET_COMMANDS = ['impacket-wmiexec', 'impacket-wmiexec.py', 'wmiexec.py'];

function which(cmd: string): string | null {
  try {
    const finder = process.platform === 'win32' ? 'where' : 'which';
    const out = execFileSync(finder, [cmd], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 }).toString().split(/\r?\n/)[0].trim();
    return out || null;
  } catch {
    return null;
  }
}

function isExecutableFile(file: string): boolean {
  try {
    if (!fs.statSync(file).isFile()) return false;
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Prefer the isolated environment made by `npm run setup:wmi`, then fall back to PATH. */
function findImpacket(): string | null {
  for (const name of IMPACKET_COMMANDS) {
    const local = path.join(IMPACKET_VENV_BIN, name);
    if (isExecutableFile(local)) return local;
  }
  for (const name of IMPACKET_COMMANDS) {
    const onPath = which(name);
    if (onPath) return onPath;
  }
  return null;
}

/** Detect which WMI transport is available on the machine running Sightline. */
export function wmiDependency(): WmiRuntime {
  if (process.platform === 'win32') {
    const ps = which('powershell.exe') || which('pwsh.exe') || which('pwsh');
    if (ps) {
      return { backend: 'windows', command: ps, note: 'Uses PowerShell and DCOM/WMI. Windows scans deploy a temporary local scanner service that removes itself.', setupCommand: null };
    }
    return { backend: null, command: null, note: 'PowerShell was not found. Install Windows PowerShell 5.1 to query WMI.', setupCommand: null };
  }
  const impacket = findImpacket();
  if (impacket) {
    return { backend: 'impacket', command: impacket, note: 'Uses Impacket wmiexec over DCOM/WMI and SMB. Windows scans deploy a temporary local scanner service that removes itself.', setupCommand: null };
  }
  return {
    backend: null,
    command: null,
    note: 'WMI from Linux needs Impacket. Install it once in an isolated Python environment inside the project folder.',
    setupCommand: 'npm run setup:wmi',
  };
}

function installedAppsPowerShell(): string {
  return `function Get-InstalledAppList {
  $paths = @(
    'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
    'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
    'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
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
}`;
}

function remoteInstalledAppsPowerShell(): string {
  return `function Get-RemoteInstalledAppList {
  param($Session)
  $hive = [uint32]2147483650
  $paths = @(
    'Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
    'Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall'
  )
  $seen = @{}
  $apps = @()
  foreach ($path in $paths) {
    $keys = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName EnumKey -Arguments @{ hDefKey = $hive; sSubKeyName = $path } -ErrorAction SilentlyContinue
    if ($null -eq $keys -or $keys.ReturnValue -ne 0 -or -not $keys.sNames) { continue }
    foreach ($key in @($keys.sNames)) {
      $subKey = $path + '\\' + [string]$key
      $nameRes = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = $hive; sSubKeyName = $subKey; sValueName = 'DisplayName' } -ErrorAction SilentlyContinue
      if ($null -eq $nameRes -or $nameRes.ReturnValue -ne 0) { continue }
      $name = ([string]$nameRes.sValue).Trim()
      if (-not $name) { continue }
      $sysRes = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetDWORDValue -Arguments @{ hDefKey = $hive; sSubKeyName = $subKey; sValueName = 'SystemComponent' } -ErrorAction SilentlyContinue
      if ($null -ne $sysRes -and $sysRes.ReturnValue -eq 0 -and [int]$sysRes.uValue -eq 1) { continue }
      $parentRes = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = $hive; sSubKeyName = $subKey; sValueName = 'ParentKeyName' } -ErrorAction SilentlyContinue
      if ($null -ne $parentRes -and $parentRes.ReturnValue -eq 0 -and ([string]$parentRes.sValue).Trim()) { continue }
      $versionRes = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = $hive; sSubKeyName = $subKey; sValueName = 'DisplayVersion' } -ErrorAction SilentlyContinue
      $pubRes = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = $hive; sSubKeyName = $subKey; sValueName = 'Publisher' } -ErrorAction SilentlyContinue
      $dateRes = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = $hive; sSubKeyName = $subKey; sValueName = 'InstallDate' } -ErrorAction SilentlyContinue
      $version = if ($null -ne $versionRes -and $versionRes.ReturnValue -eq 0) { ([string]$versionRes.sValue).Trim() } else { '' }
      $publisher = if ($null -ne $pubRes -and $pubRes.ReturnValue -eq 0) { ([string]$pubRes.sValue).Trim() } else { '' }
      $installDate = if ($null -ne $dateRes -and $dateRes.ReturnValue -eq 0) { ([string]$dateRes.sValue).Trim() } else { '' }
      $dedupeKey = $name.ToLower() + '|' + $version.ToLower() + '|' + $publisher.ToLower()
      if ($seen.ContainsKey($dedupeKey)) { continue }
      $seen[$dedupeKey] = $true
      $apps += [pscustomobject]@{
        name = $name
        version = $(if ($version) { $version } else { $null })
        publisher = $(if ($publisher) { $publisher } else { $null })
        installDate = $(if ($installDate) { $installDate } else { $null })
      }
    }
  }
  return @($apps | Sort-Object -Property name)
}`;
}

function ipConfigurationsPowerShell(): string {
  return `function Get-IpConfigurations {
  param($Session)
  $adapters = @()
  if ($Session) {
    $adapters = @(Get-CimInstance -CimSession $Session -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" -ErrorAction SilentlyContinue)
  } else {
    $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" -ErrorAction SilentlyContinue)
  }
  $configs = @()
  foreach ($adapter in $adapters) {
    $addresses = @($adapter.IPAddress)
    $subnets = @($adapter.IPSubnet)
    $gateway = @($adapter.DefaultIPGateway | Where-Object { $_ }) | Select-Object -First 1
    $mac = ([string]$adapter.MACAddress).Trim()
    $interface = ([string]$adapter.Description).Trim()
    for ($i = 0; $i -lt $addresses.Count; $i++) {
      $address = ([string]$addresses[$i]).Trim()
      if ($address -notmatch '^\\d{1,3}(\\.\\d{1,3}){3}$') { continue }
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
}`;
}

function memoryModulesPowerShell(): string {
  return `function Get-MemoryModules {
  param($Session)
  $array = @()
  $chips = @()
  if ($Session) {
    $array = @(Get-CimInstance -CimSession $Session -ClassName Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue)
    $chips = @(Get-CimInstance -CimSession $Session -ClassName Win32_PhysicalMemory -ErrorAction SilentlyContinue)
  } else {
    $array = @(Get-CimInstance -ClassName Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue)
    $chips = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction SilentlyContinue)
  }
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
}`;
}

function windowsSharesPowerShell(): string {
  return `function Get-WindowsShares {
  param($Session)
  $items = @()
  if ($Session) {
    $items = @(Get-CimInstance -CimSession $Session -ClassName Win32_Share -ErrorAction SilentlyContinue)
  } else {
    $items = @(Get-CimInstance -ClassName Win32_Share -ErrorAction SilentlyContinue)
  }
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
}`;
}

function installedPrintersPowerShell(): string {
  return `function Get-InstalledPrinters {
  param($Session)
  $items = @()
  if ($Session) {
    $items = @(Get-CimInstance -CimSession $Session -ClassName Win32_Printer -ErrorAction SilentlyContinue)
  } else {
    $items = @(Get-CimInstance -ClassName Win32_Printer -ErrorAction SilentlyContinue)
  }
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
      if ($port.StartsWith('\\') -or $port -match '^(IP_|WSD-|TCPPORT|Standard TCP/IP)') { $isNetwork = $true }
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
}`;
}

function pendingRestartPowerShell(): string {
  return `function Get-PendingRestart {
  param($Session)
  $requiredReasons = @()
  $optionalReasons = @()
  $hklm = [uint32]2147483650
  function Test-SightlineRegistryKey {
    param($Session, [string]$Path)
    if ($Session) {
      $res = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName EnumKey -Arguments @{ hDefKey = $hklm; sSubKeyName = $Path } -ErrorAction SilentlyContinue
      return ($null -ne $res -and [int]$res.ReturnValue -eq 0)
    }
    try { return (Test-Path -LiteralPath ('HKLM:\\' + $Path)) } catch { return $false }
  }
  function Get-SightlineRegistryString {
    param($Session, [string]$Path, [string]$Name)
    if ($Session) {
      $res = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = $hklm; sSubKeyName = $Path; sValueName = $Name } -ErrorAction SilentlyContinue
      if ($null -eq $res -or [int]$res.ReturnValue -ne 0) { return '' }
      return ([string]$res.sValue).Trim()
    }
    try {
      $item = Get-ItemProperty -LiteralPath ('HKLM:\\' + $Path) -Name $Name -ErrorAction SilentlyContinue
      return ([string]$item.$Name).Trim()
    } catch { return '' }
  }
  function Test-SightlineRegistryMultiString {
    param($Session, [string]$Path, [string]$Name)
    if ($Session) {
      $res = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName GetMultiStringValue -Arguments @{ hDefKey = $hklm; sSubKeyName = $Path; sValueName = $Name } -ErrorAction SilentlyContinue
      if ($null -eq $res -or [int]$res.ReturnValue -ne 0) { return $false }
      return (@($res.sValue | Where-Object { $_ }).Count -gt 0)
    }
    try {
      $item = Get-ItemProperty -LiteralPath ('HKLM:\\' + $Path) -Name $Name -ErrorAction SilentlyContinue
      return (@($item.$Name | Where-Object { $_ }).Count -gt 0)
    } catch { return $false }
  }
  function Get-SightlineRegistrySubKeyNames {
    param($Session, [string]$Path)
    if ($Session) {
      $res = Invoke-CimMethod -CimSession $Session -Namespace 'root/default' -ClassName StdRegProv -MethodName EnumKey -Arguments @{ hDefKey = $hklm; sSubKeyName = $Path } -ErrorAction SilentlyContinue
      if ($null -eq $res -or [int]$res.ReturnValue -ne 0 -or $null -eq $res.sNames) { return @() }
      return @($res.sNames)
    }
    try {
      if (-not (Test-Path -LiteralPath ('HKLM:\\' + $Path))) { return @() }
      return @(Get-ChildItem -LiteralPath ('HKLM:\\' + $Path) -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    } catch { return @() }
  }
  try {
    if (Test-SightlineRegistryKey $Session 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') {
      $requiredReasons += 'Windows Update needs a restart'
    }
  } catch { }
  try {
    if (Test-SightlineRegistryKey $Session 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') {
      $requiredReasons += 'Windows servicing needs a restart'
    }
  } catch { }
  try {
    $activeName = Get-SightlineRegistryString $Session 'SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName' 'ComputerName'
    $pendingName = Get-SightlineRegistryString $Session 'SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName' 'ComputerName'
    if ($activeName -and $pendingName -and $activeName -ne $pendingName) {
      $requiredReasons += 'Computer name change needs a restart'
    }
  } catch { }
  try {
    $netlogonKeys = @(Get-SightlineRegistrySubKeyNames $Session 'SYSTEM\\CurrentControlSet\\Services\\Netlogon')
    if (($netlogonKeys -contains 'JoinDomain') -or ($netlogonKeys -contains 'AvoidSpnSet')) {
      $requiredReasons += 'Domain join needs a restart'
    }
  } catch { }
  try {
    $pendingFiles = (Test-SightlineRegistryMultiString $Session 'SYSTEM\\CurrentControlSet\\Control\\Session Manager' 'PendingFileRenameOperations') -or (Test-SightlineRegistryMultiString $Session 'SYSTEM\\CurrentControlSet\\Control\\Session Manager' 'PendingFileRenameOperations2')
    if ($pendingFiles) {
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
}`;
}

function remoteQueryScript(): string {
  return `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
${installedAppsPowerShell()}
${ipConfigurationsPowerShell()}
${memoryModulesPowerShell()}
${windowsSharesPowerShell()}
${installedPrintersPowerShell()}
${pendingRestartPowerShell()}
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$enclosure = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"
$nic = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | Select-Object -First 1
[pscustomobject]@{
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
  ipConfigurations = @(Get-IpConfigurations)
  memoryModules = @(Get-MemoryModules)
  shares = @(Get-WindowsShares)
  printers = @(Get-InstalledPrinters)
  pendingRestart = Get-PendingRestart
  installedApps = @(Get-InstalledAppList)
} | ConvertTo-Json -Compress -Depth 5
`.trim();
}

function normalizeHostValue(value: string): string {
  return value.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase().replace(/\.$/, '');
}

/** True when the target is this machine (an adapter address, loopback, or the local host name). */
export function isLocalHost(host: string): boolean {
  const target = normalizeHostValue(host);
  if (!target) return false;
  if (target === 'localhost' || target === '127.0.0.1' || target === '::1') return true;
  if (target === normalizeHostValue(os.hostname())) return true;
  for (const addresses of Object.values(os.networkInterfaces())) {
    for (const address of addresses ?? []) {
      if (normalizeHostValue(address.address) === target) return true;
    }
  }
  return false;
}

export function wmiErrorHint(message: string): string {
  if (/0x80070005|E_ACCESSDENIED|access is denied/i.test(message)) {
    return 'Access to WMI was denied (0x80070005). Check the WMI profile username and password. For a local account on the target, enter the target computer name as the domain (for example TARGETPC\\user). The account needs local administrator rights on the target. On a workgroup PC, Remote UAC can also block local accounts. If the target is this PC, scan its local IP address so Sightline can read it without DCOM.';
  }
  if (/0x800706ba|RPC server is unavailable|The RPC server is unavailable/i.test(message)) {
    return 'The target did not answer WMI over DCOM. Check that TCP 135 and the WMI-In firewall rule are open on the target, and that the Winmgmt service runs.';
  }
  return '';
}

export function localWindowsScript(host: string): string {
  const safeHost = host.replace(/[^a-zA-Z0-9.:-]/g, '');
  return `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
${remoteInstalledAppsPowerShell()}
${ipConfigurationsPowerShell()}
${memoryModulesPowerShell()}
${windowsSharesPowerShell()}
${installedPrintersPowerShell()}
${pendingRestartPowerShell()}
$sec = ConvertTo-SecureString $env:SIGHTLINE_WMI_PASSWORD -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($env:SIGHTLINE_WMI_USER, $sec)
$s = $null
try {
  $s = New-CimSession -ComputerName '${safeHost}' -Credential $cred -SessionOption (New-CimSessionOption -Protocol Dcom)
  $os = Get-CimInstance -CimSession $s -ClassName Win32_OperatingSystem
  $cs = Get-CimInstance -CimSession $s -ClassName Win32_ComputerSystem
  $bios = Get-CimInstance -CimSession $s -ClassName Win32_BIOS
  $enclosure = Get-CimInstance -CimSession $s -ClassName Win32_SystemEnclosure | Select-Object -First 1
  $cpu = Get-CimInstance -CimSession $s -ClassName Win32_Processor | Select-Object -First 1
  $disk = Get-CimInstance -CimSession $s -ClassName Win32_LogicalDisk -Filter "DriveType=3"
  $nic = Get-CimInstance -CimSession $s -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | Select-Object -First 1
  $installedApps = @()
  try {
    $installedApps = @(Get-RemoteInstalledAppList -Session $s)
  } catch { }
  $ipConfigurations = @(Get-IpConfigurations -Session $s)
  $memoryModules = @(Get-MemoryModules -Session $s)
  $shares = @(Get-WindowsShares -Session $s)
  $printers = @(Get-InstalledPrinters -Session $s)
  $pendingRestart = Get-PendingRestart -Session $s
  [pscustomobject]@{
    hostname = $cs.Name; manufacturer = $cs.Manufacturer; model = $cs.Model; serial = $bios.SerialNumber
    chassisTypes = @($enclosure.ChassisTypes)
    os = $os.Caption; osVersion = $os.Version; loggedOnUser = $cs.UserName; lastBoot = $os.LastBootUpTime; cpu = $cpu.Name
    cores = $cs.NumberOfLogicalProcessors; memoryBytes = $cs.TotalPhysicalMemory
    diskBytes = (($disk | Measure-Object -Property Size -Sum).Sum); mac = $nic.MACAddress
    ipConfigurations = $ipConfigurations
    memoryModules = $memoryModules
    shares = $shares
    printers = $printers
    pendingRestart = $pendingRestart
    installedApps = $installedApps
  } | ConvertTo-Json -Compress -Depth 5
} finally {
  if ($s) { Remove-CimSession $s -ErrorAction SilentlyContinue }
}
`.trim();
}

function execFileAsync(file: string, args: string[], options: { timeout: number; env?: NodeJS.ProcessEnv }): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { timeout: options.timeout, maxBuffer: 4 * 1024 * 1024, env: options.env, windowsHide: true }, (error, stdout, stderr) => {
      if (error) {
        const detail = String(stderr || '').trim().split(/\r?\n/).slice(-2).join(' ');
        const reason = error.killed ? `timed out after ${options.timeout} ms` : (detail || error.message);
        reject(new Error(reason));
        return;
      }
      resolve({ stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

function extractJson(output: string): Record<string, unknown> {
  const clean = output.replace(/\r/g, '');
  const start = clean.indexOf('{');
  const end = clean.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) {
    throw new Error(`WMI did not return JSON. Output: ${clean.slice(0, 180).replace(/\s+/g, ' ').trim() || '(empty)'}`);
  }
  try {
    return JSON.parse(clean.slice(start, end + 1)) as Record<string, unknown>;
  } catch (err) {
    throw new Error(`Could not parse WMI output: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function parseBootTime(value: unknown): number | null {
  if (typeof value === 'number') return value;
  if (typeof value === 'string') {
    const ms = value.match(/\/Date\((\d+)/);
    if (ms) return Number(ms[1]);
    const parsed = Date.parse(value);
    if (!Number.isNaN(parsed)) return parsed;
  }
  return null;
}

async function runLocalWmiQuery(timeout: number): Promise<Record<string, unknown>> {
  const dependency = wmiDependency();
  if (!dependency.backend || !dependency.command) throw new Error(dependency.note);
  if (dependency.backend !== 'windows') {
    throw new Error('Local Windows inventory needs PowerShell on the Sightline host.');
  }
  const { stdout } = await execFileAsync(
    dependency.command,
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', remoteQueryScript()],
    { timeout },
  );
  return extractJson(stdout);
}

async function runWmiQuery(host: string, cfg: WmiConfig): Promise<Record<string, unknown>> {
  const timeout = cfg.timeoutMs ?? 30000;
  if (process.platform === 'win32' && isLocalHost(host)) return runLocalWmiQuery(timeout);
  const dependency = wmiDependency();
  if (!dependency.backend || !dependency.command) throw new Error(dependency.note);

  if (dependency.backend === 'windows') {
    const { stdout } = await execFileAsync(
      dependency.command,
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', localWindowsScript(host)],
      {
        timeout,
        env: {
          ...process.env,
          SIGHTLINE_WMI_PASSWORD: cfg.password,
          SIGHTLINE_WMI_USER: cfg.domain ? `${cfg.domain}\\${cfg.username}` : cfg.username,
        },
      },
    );
    return extractJson(stdout);
  }

  const targetUser = cfg.domain ? `${cfg.domain}/${cfg.username}` : cfg.username;
  const target = `${targetUser}:${cfg.password}@${host}`;
  const encoded = Buffer.from(remoteQueryScript(), 'utf16le').toString('base64');
  const cmd = `powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}`;
  const { stdout, stderr } = await execFileAsync(dependency.command, [target, cmd], { timeout });
  try {
    return extractJson(stdout);
  } catch (err) {
    throw new Error(`${err instanceof Error ? err.message : String(err)} ${stderr ? stderr.split(/\r?\n/).slice(-1)[0].slice(0, 160) : ''}`.trim());
  }
}

function cleanAppText(value: unknown, max: number): string | null {
  if (value === null || value === undefined) return null;
  const text = String(value).trim().slice(0, max);
  return text || null;
}

export function normalizeInstalledApps(value: unknown): InstalledApp[] {
  let items: unknown[] = [];
  if (Array.isArray(value)) items = value;
  else if (value && typeof value === 'object') items = [value];
  const map = new Map<string, InstalledApp>();
  for (const raw of items) {
    let name = '';
    let version: string | null = null;
    let publisher: string | null = null;
    let installDate: string | null = null;
    if (typeof raw === 'string') {
      name = raw.trim();
    } else if (raw && typeof raw === 'object') {
      const item = raw as Record<string, unknown>;
      name = String(item.name ?? item.displayName ?? '').trim();
      version = cleanAppText(item.version ?? item.displayVersion, 120);
      publisher = cleanAppText(item.publisher, 200);
      installDate = cleanAppText(item.installDate, 32);
    }
    if (!name) continue;
    const displayName = name.slice(0, 240);
    const key = `${displayName.toLowerCase()}|${(version ?? '').toLowerCase()}|${(publisher ?? '').toLowerCase()}`;
    if (map.has(key)) continue;
    map.set(key, { name: displayName, version, publisher, installDate });
    if (map.size >= 500) break;
  }
  return [...map.values()].sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }) || (a.version ?? '').localeCompare(b.version ?? ''));
}

function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function ipSortValue(ip: string): number {
  return ip.split('.').reduce((acc, part) => acc * 256 + Number(part), 0);
}

export function normalizeIpConfigurations(value: unknown): IpConfiguration[] {
  if (!Array.isArray(value)) return [];
  const map = new Map<string, IpConfiguration>();
  for (const raw of value) {
    let ip = '';
    let subnet: string | null = null;
    let gateway: string | null = null;
    let mac: string | null = null;
    let iface: string | null = null;
    if (typeof raw === 'string') {
      ip = raw.trim();
    } else if (raw && typeof raw === 'object') {
      const item = raw as Record<string, unknown>;
      ip = String(item.ip ?? item.ipAddress ?? item.address ?? '').trim();
      subnet = cleanAppText(item.subnet ?? item.ipSubnet, 64);
      gateway = cleanAppText(item.gateway ?? item.defaultGateway, 120);
      mac = cleanAppText(item.mac ?? item.macAddress, 64);
      iface = cleanAppText(item.interface ?? item.description ?? item.name, 200);
    }
    if (!isValidIpv4(ip)) continue;
    const previous = map.get(ip);
    map.set(ip, {
      ip,
      subnet: subnet ?? previous?.subnet ?? null,
      gateway: gateway ?? previous?.gateway ?? null,
      mac: mac ?? previous?.mac ?? null,
      interface: iface ?? previous?.interface ?? null,
    });
  }
  return [...map.values()].sort((a, b) => ipSortValue(a.ip) - ipSortValue(b.ip));
}

export function normalizeMemoryModules(value: unknown): MemoryModule[] {
  let items: unknown[] = [];
  if (Array.isArray(value)) items = value;
  else if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) items = parsed;
    } catch {
      return [];
    }
  }
  const map = new Map<string, MemoryModule>();
  for (const raw of items) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const item = raw as Record<string, unknown>;
    const slot = cleanAppText(item.slot ?? item.deviceLocator ?? item.locator ?? item.bankLabel ?? item.name, 120);
    if (!slot) continue;
    let capacityGb: number | null = null;
    const rawCapacity = item.capacityGb ?? item.capacity_gb ?? item.capacity;
    if (rawCapacity !== null && rawCapacity !== undefined && rawCapacity !== '') {
      const parsed = Number(rawCapacity);
      if (Number.isFinite(parsed) && parsed > 0) capacityGb = Math.round(parsed * 100) / 100;
    }
    let inUse: boolean;
    if (typeof item.inUse === 'boolean') inUse = item.inUse;
    else if (typeof item.inUse === 'string') inUse = /^(true|1|yes|in use|used|installed)$/i.test(item.inUse.trim());
    else if (typeof item.inUse === 'number') inUse = item.inUse !== 0;
    else if (typeof item.status === 'string') inUse = /in use|used|installed/i.test(item.status);
    else inUse = capacityGb !== null;
    const key = slot.toLowerCase();
    if (map.has(key)) continue;
    map.set(key, { slot, capacityGb, inUse });
    if (map.size >= 64) break;
  }
  return [...map.values()].sort((a, b) =>
    Number(b.inUse) - Number(a.inUse) || a.slot.localeCompare(b.slot, undefined, { numeric: true, sensitivity: 'base' }));
}

function shareTypeLabel(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null;
  const numeric = typeof value === 'number' ? value : (/^\d+$/.test(String(value).trim()) ? Number(String(value).trim()) : null);
  if (numeric !== null && Number.isFinite(numeric)) {
    const code = Math.trunc(numeric) & 0xffff;
    if (code === 0) return 'Disk drive';
    if (code === 1) return 'Print queue';
    if (code === 2) return 'Device';
    if (code === 3) return 'IPC';
    return `Type ${Math.trunc(numeric)}`;
  }
  return cleanAppText(value, 60);
}

export function normalizeWindowsShares(value: unknown): WindowsShare[] {
  let items: unknown[] = [];
  if (Array.isArray(value)) items = value;
  else if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) items = parsed;
    } catch {
      return [];
    }
  } else if (value && typeof value === 'object') items = [value];
  const map = new Map<string, WindowsShare>();
  for (const raw of items) {
    let name: string | null = null;
    let path: string | null = null;
    let description: string | null = null;
    let type: string | null = null;
    if (typeof raw === 'string') {
      name = cleanAppText(raw, 160);
    } else if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      const item = raw as Record<string, unknown>;
      name = cleanAppText(item.name ?? item.shareName, 160);
      path = cleanAppText(item.path ?? item.folderPath, 260);
      description = cleanAppText(item.description ?? item.caption, 260);
      type = shareTypeLabel(item.type ?? item.shareType);
    }
    if (!name) continue;
    const key = name.toLowerCase();
    if (map.has(key)) continue;
    map.set(key, { name, path, description, type });
    if (map.size >= 200) break;
  }
  return [...map.values()].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
}

function printerBoolean(value: unknown): boolean {
  return value === true || value === 1 || /^true$/i.test(String(value ?? '').trim());
}

function printerStatusLabel(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null;
  const numeric = typeof value === 'number' ? value : (/^\d+$/.test(String(value).trim()) ? Number(String(value).trim()) : null);
  if (numeric !== null && Number.isFinite(numeric)) {
    const labels: Record<number, string> = { 1: 'Other', 2: 'Unknown', 3: 'Idle', 4: 'Printing', 5: 'Warmup', 6: 'Stopped', 7: 'Offline' };
    return labels[numeric] ?? `Status ${numeric}`;
  }
  return cleanAppText(value, 60);
}

export function normalizeInstalledPrinters(value: unknown): InstalledPrinter[] {
  let items: unknown[] = [];
  if (Array.isArray(value)) items = value;
  else if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) items = parsed;
    } catch {
      return [];
    }
  } else if (value && typeof value === 'object') items = [value];
  const map = new Map<string, InstalledPrinter>();
  for (const raw of items) {
    let name: string | null = null;
    let kind: 'local' | 'network' = 'local';
    let port: string | null = null;
    let driver: string | null = null;
    let shared = false;
    let shareName: string | null = null;
    let isDefault = false;
    let status: string | null = null;
    if (typeof raw === 'string') {
      name = cleanAppText(raw, 200);
    } else if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      const item = raw as Record<string, unknown>;
      name = cleanAppText(item.name ?? item.printerName, 200);
      const rawKind = item.kind ?? item.printerType ?? item.type;
      if (typeof rawKind === 'string' && /network|remote/i.test(rawKind)) kind = 'network';
      else if (typeof rawKind === 'string' && /local/i.test(rawKind)) kind = 'local';
      else if (item.network === true || item.local === false) kind = 'network';
      port = cleanAppText(item.port ?? item.portName, 200);
      driver = cleanAppText(item.driver ?? item.driverName, 200);
      shared = printerBoolean(item.shared);
      shareName = cleanAppText(item.shareName, 160);
      isDefault = printerBoolean(item.default ?? item.isDefault ?? item.defaultPrinter);
      status = printerStatusLabel(item.status ?? item.printerStatus ?? item.state);
    }
    if (!name) continue;
    const key = name.toLowerCase();
    if (map.has(key)) continue;
    map.set(key, { name, kind, port, driver, shared, shareName, default: isDefault, status });
    if (map.size >= 200) break;
  }
  return [...map.values()].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
}

function cleanRestartReasons(value: unknown): string[] {
  let items: unknown[] = [];
  if (Array.isArray(value)) items = value;
  else if (typeof value === 'string') items = [value];
  const out: string[] = [];
  for (const raw of items) {
    const text = cleanAppText(raw, 200);
    if (text && !out.includes(text)) out.push(text);
    if (out.length >= 12) break;
  }
  return out;
}

export function normalizePendingRestart(value: unknown): PendingRestart | null {
  let raw = value;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return null; }
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const item = raw as Record<string, unknown>;
  const explicitLevel: PendingRestartLevel | null = item.level === 'required' || item.level === 'optional' ? item.level : null;
  let requiredReasons = cleanRestartReasons(item.requiredReasons);
  let optionalReasons = cleanRestartReasons(item.optionalReasons);
  let reasons = cleanRestartReasons(item.reasons);
  if (!requiredReasons.length && !optionalReasons.length && reasons.length && explicitLevel) {
    if (explicitLevel === 'required') requiredReasons = reasons;
    else optionalReasons = reasons;
  }
  if (!reasons.length) reasons = Array.from(new Set([...requiredReasons, ...optionalReasons]));
  const pending = item.pending === false ? false : item.pending === true || reasons.length > 0;
  const collectedAt = typeof item.collectedAt === 'string' && item.collectedAt.trim() && !Number.isNaN(Date.parse(item.collectedAt))
    ? item.collectedAt
    : new Date().toISOString();
  if (!pending) {
    return { pending: false, level: null, reasons: [], requiredReasons: [], optionalReasons: [], collectedAt };
  }
  const level: PendingRestartLevel = requiredReasons.length > 0
    ? 'required'
    : optionalReasons.length > 0 ? 'optional' : explicitLevel ?? 'optional';
  return { pending: true, level, reasons, requiredReasons, optionalReasons, collectedAt };
}

const LAPTOP_CHASSIS_TYPES = new Set([8, 9, 10, 11, 14, 30, 31, 32]);
const SERVER_CHASSIS_TYPES = new Set([23, 28, 29]);

/** Read SMBIOS chassis type codes from Win32_SystemEnclosure.ChassisTypes. */
export function normalizeChassisTypes(value: unknown): number[] {
  const raw = Array.isArray(value) ? value : value === null || value === undefined || value === '' ? [] : [value];
  const result: number[] = [];
  for (const item of raw) {
    const code = typeof item === 'number' ? item : Number(String(item ?? '').trim());
    if (Number.isInteger(code) && code >= 1 && code <= 36 && !result.includes(code)) result.push(code);
  }
  return result;
}

/** Decide server, laptop or workstation from the chassis type, with OS and model name as fallbacks. */
export function classifyWindowsAssetType(chassisTypes: unknown, osCaption: string | null, model: string | null): AssetType {
  if (/server/i.test(osCaption ?? '') || /server/i.test(String(model ?? ''))) return 'server';
  const codes = normalizeChassisTypes(chassisTypes);
  if (codes.some((code) => SERVER_CHASSIS_TYPES.has(code))) return 'server';
  if (codes.some((code) => LAPTOP_CHASSIS_TYPES.has(code))) return 'laptop';
  return 'workstation';
}

export function wmiFactFromData(data: Record<string, unknown>, host: string, options: { tags?: string[] } = {}): WmiFact {
  const osCaption = String(data.os ?? '').replace(/^Microsoft\s+/i, '').trim() || null;
  const type = classifyWindowsAssetType(data.chassisTypes, osCaption, data.model ? String(data.model) : null);
  const boot = parseBootTime(data.lastBoot);
  const uptimeHours = boot ? Math.max(0, Math.round((Date.now() - boot) / 3600000)) : null;
  const memoryBytes = Number(data.memoryBytes);
  const diskBytes = Number(data.diskBytes);
  const cores = Number(data.cores);
  const hostname = String(data.hostname ?? host).trim() || host;
  let ipConfigurations = normalizeIpConfigurations(data.ipConfigurations);
  if (!ipConfigurations.length && Array.isArray(data.ipAddresses)) {
    ipConfigurations = normalizeIpConfigurations(data.ipAddresses.map((ip) => ({
      ip: String(ip ?? ''),
      mac: data.mac ? String(data.mac) : null,
    })));
  }
  return {
    hostname,
    ip: host,
    ipConfigurations,
    type,
    manufacturer: data.manufacturer ? String(data.manufacturer).replace(/ Inc\.?$| Corporation$| Corp\.?$/i, '').trim() : null,
    model: data.model ? String(data.model) : null,
    serial: data.serial && !/to be filled|default string|none/i.test(String(data.serial)) ? String(data.serial) : null,
    os: osCaption,
    osVersion: data.osVersion ? String(data.osVersion) : null,
    loggedOnUser: data.loggedOnUser ? String(data.loggedOnUser).trim() || null : null,
    pendingRestart: normalizePendingRestart(data.pendingRestart),
    installedApps: normalizeInstalledApps(data.installedApps),
    cpuModel: data.cpu ? String(data.cpu).replace(/\s+/g, ' ').trim() : null,
    cpuCores: Number.isFinite(cores) && cores > 0 ? cores : null,
    memoryGb: Number.isFinite(memoryBytes) && memoryBytes > 0 ? Math.round(memoryBytes / 1024 ** 3) : null,
    memoryModules: normalizeMemoryModules(data.memoryModules),
    shares: normalizeWindowsShares(data.shares ?? data.windowsShares),
    printers: normalizeInstalledPrinters(data.printers),
    diskGb: Number.isFinite(diskBytes) && diskBytes > 0 ? Math.round(diskBytes / 1024 ** 3) : null,
    uptimeHours,
    mac: data.mac ? String(data.mac) : null,
    sources: ['wmi'],
    tags: options.tags ?? ['wmi-verified'],
  };
}

export async function wmiCollect(host: string, cfg: WmiConfig): Promise<WmiFact> {
  const data = await runWmiQuery(host, cfg);
  return wmiFactFromData(data, host);
}

// Win32_OperatingSystem.Win32Shutdown flags: 0 log off, 1 shut down, 2 restart.
export const WINDOWS_POWER_ACTION_FLAGS: Record<WindowsPowerAction, number> = { logoff: 0, shutdown: 1, restart: 2 };
export const WINDOWS_POWER_ACTION_LABELS: Record<WindowsPowerAction, string> = { logoff: 'Log out user', shutdown: 'Shut down', restart: 'Restart' };

function windowsPowerActionVerb(action: WindowsPowerAction): string {
  if (action === 'logoff') return 'log out the current user';
  if (action === 'shutdown') return 'shut down';
  return 'restart';
}

/** Build the PowerShell script that calls Win32Shutdown. A remote host uses a DCOM CimSession with saved credentials. */
export function windowsPowerActionScript(action: WindowsPowerAction, remoteHost?: string): string {
  const flags = WINDOWS_POWER_ACTION_FLAGS[action];
  if (flags === undefined) throw new Error('Unknown Windows power action.');
  if (!remoteHost) {
    return `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$r = Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown -Arguments @{ Flags = ${flags} }
[pscustomobject]@{ returnValue = [int]$r.ReturnValue; flags = ${flags} } | ConvertTo-Json -Compress
`.trim();
  }
  const safeHost = remoteHost.replace(/[^a-zA-Z0-9.:-]/g, '');
  return `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$sec = ConvertTo-SecureString $env:SIGHTLINE_WMI_PASSWORD -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($env:SIGHTLINE_WMI_USER, $sec)
$s = $null
try {
  $s = New-CimSession -ComputerName '${safeHost}' -Credential $cred -SessionOption (New-CimSessionOption -Protocol Dcom)
  $os = Get-CimInstance -CimSession $s -ClassName Win32_OperatingSystem
  $r = Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown -Arguments @{ Flags = ${flags} }
  [pscustomobject]@{ returnValue = [int]$r.ReturnValue; flags = ${flags} } | ConvertTo-Json -Compress
} finally {
  if ($s) { Remove-CimSession $s -ErrorAction SilentlyContinue }
}
`.trim();
}

function windowsPowerFailure(action: WindowsPowerAction, returnValue: number): string {
  const reasons: Record<number, string> = {
    2: 'Access was denied. Use an account that is a local administrator on the target.',
    3: 'The account does not have the required privilege. Use a local administrator account on the target.',
    5: 'The target rejected the request.',
    8: 'Windows reported an unknown failure.',
    21: 'The target rejected the action parameters.',
    22: 'The required Windows service is not started.',
  };
  const reason = reasons[returnValue];
  return `Windows could not ${windowsPowerActionVerb(action)} (Win32Shutdown returned ${returnValue}).${reason ? ` ${reason}` : ''}`;
}

/** Run a real Windows power action through WMI. This changes the state of the target computer. */
export async function runWindowsPowerAction(
  host: string,
  cfg: WmiConfig,
  action: WindowsPowerAction,
  runner: typeof execFileAsync = execFileAsync,
): Promise<{ backend: 'windows' | 'impacket'; flags: number }> {
  const flags = WINDOWS_POWER_ACTION_FLAGS[action];
  if (flags === undefined) throw new Error('Unknown Windows power action.');
  const dependency = wmiDependency();
  if (!dependency.backend || !dependency.command) throw new Error(dependency.note);
  const timeout = cfg.timeoutMs ?? 30000;
  const parse = (stdout: string) => {
    const data = extractJson(stdout);
    const returnValue = Number(data.returnValue);
    if (returnValue !== 0) throw new Error(windowsPowerFailure(action, returnValue));
  };
  try {
    if (process.platform === 'win32' && isLocalHost(host)) {
      if (dependency.backend !== 'windows') throw new Error('Local Windows power actions need PowerShell on the Sightline host.');
      const { stdout } = await runner(
        dependency.command,
        ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', windowsPowerActionScript(action)],
        { timeout },
      );
      parse(stdout);
      return { backend: 'windows', flags };
    }
    if (dependency.backend === 'windows') {
      const { stdout } = await runner(
        dependency.command,
        ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', windowsPowerActionScript(action, host)],
        {
          timeout,
          env: {
            ...process.env,
            SIGHTLINE_WMI_PASSWORD: cfg.password,
            SIGHTLINE_WMI_USER: cfg.domain ? `${cfg.domain}\\${cfg.username}` : cfg.username,
          },
        },
      );
      parse(stdout);
      return { backend: 'windows', flags };
    }
    const targetUser = cfg.domain ? `${cfg.domain}/${cfg.username}` : cfg.username;
    const target = `${targetUser}:${cfg.password}@${host}`;
    const encoded = Buffer.from(windowsPowerActionScript(action), 'utf16le').toString('base64');
    const cmd = `powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}`;
    const { stdout, stderr } = await runner(dependency.command, [target, cmd], { timeout });
    try {
      parse(stdout);
    } catch (err) {
      const detail = stderr ? stderr.split(/\r?\n/).slice(-1)[0].slice(0, 160) : '';
      throw new Error(`${err instanceof Error ? err.message : String(err)} ${detail}`.trim());
    }
    return { backend: 'impacket', flags };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const hint = wmiErrorHint(message);
    throw new Error(hint && !message.includes(hint) ? `${message} ${hint}` : message);
  }
}

/** Launch a PowerShell script on the target through WMI. Use this for fire-and-forget commands. */
export async function launchWmiPowerShell(
  host: string,
  cfg: WmiConfig,
  script: string,
  timeoutMs = cfg.timeoutMs ?? 30000,
): Promise<{ backend: 'windows' | 'impacket'; stdout: string; stderr: string; processId?: number }> {
  const dependency = wmiDependency();
  if (!dependency.backend || !dependency.command) throw new Error(dependency.note);
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const remoteCommand = `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${encoded}`;

  if (dependency.backend === 'windows') {
    const safeHost = host.replace(/[^a-zA-Z0-9.:-]/g, '');
    const createScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$sec = ConvertTo-SecureString $env:SIGHTLINE_WMI_PASSWORD -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($env:SIGHTLINE_WMI_USER, $sec)
$s = $null
try {
  $s = New-CimSession -ComputerName '${safeHost}' -Credential $cred -SessionOption (New-CimSessionOption -Protocol Dcom)
  $r = Invoke-CimMethod -CimSession $s -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $env:SIGHTLINE_REMOTE_COMMAND }
  [pscustomobject]@{ returnValue = $r.ReturnValue; processId = $r.ProcessId } | ConvertTo-Json -Compress
} finally {
  if ($s) { Remove-CimSession $s -ErrorAction SilentlyContinue }
}
`.trim();
    const { stdout } = await execFileAsync(
      dependency.command,
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', createScript],
      {
        timeout: timeoutMs,
        env: {
          ...process.env,
          SIGHTLINE_WMI_PASSWORD: cfg.password,
          SIGHTLINE_WMI_USER: cfg.domain ? `${cfg.domain}\\${cfg.username}` : cfg.username,
          SIGHTLINE_REMOTE_COMMAND: remoteCommand,
        },
      },
    );
    const data = extractJson(stdout);
    const returnValue = Number(data.returnValue);
    if (returnValue !== 0) {
      throw new Error(`WMI could not start the remote PowerShell process (Win32_Process.Create returned ${returnValue}).`);
    }
    return { backend: 'windows', stdout: '', stderr: '', processId: Number(data.processId) || undefined };
  }

  const targetUser = cfg.domain ? `${cfg.domain}/${cfg.username}` : cfg.username;
  const target = `${targetUser}:${cfg.password}@${host}`;
  const { stdout, stderr } = await execFileAsync(dependency.command, [target, remoteCommand], { timeout: timeoutMs });
  return { backend: 'impacket', stdout, stderr };
}

export async function wmiTest(host: string, cfg: WmiConfig): Promise<string> {
  const started = Date.now();
  const fact = await wmiCollect(host, cfg);
  const ms = Date.now() - started;
  return `WMI replied in ${ms} ms · ${fact.hostname} · ${fact.os ?? 'Windows'} ${fact.osVersion ?? ''}`.trim();
}

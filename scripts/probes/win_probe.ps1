$ErrorActionPreference = 'SilentlyContinue'

$cs = Get-CimInstance Win32_ComputerSystem
$bb = Get-CimInstance Win32_BaseBoard
$bios = Get-CimInstance Win32_BIOS
$prod = Get-CimInstance Win32_ComputerSystemProduct
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1

$uptimeHours = if ($os.LastBootUpTime) { [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1) } else { 0 }

# RAM DIMMs
$dimms = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
    @{
        locator = $_.DeviceLocator
        manufacturer = ($_.Manufacturer -as [string]).Trim()
        part_number = ($_.PartNumber -as [string]).Trim()
        size_gb = [math]::Round($_.Capacity / 1GB, 0)
        rated_speed = $_.Speed
        configured_speed = $_.ConfiguredClockSpeed
        voltage_mv = $_.ConfiguredVoltage
    }
})

# GPU
$gpuList = @(Get-CimInstance Win32_VideoController | ForEach-Object {
    @{
        name = $_.Name
        driver_version = $_.DriverVersion
        driver_date = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { $null }
        status = $_.Status
    }
})
$primaryGpu = $gpuList | Where-Object { $_.name -match 'NVIDIA|AMD Radeon RX|Intel Arc' } | Select-Object -First 1
if (-not $primaryGpu) { $primaryGpu = $gpuList | Select-Object -First 1 }

# Kernel memory pools & RAM
$memCounters = @{}
try {
    Get-Counter '\Memory\Pool Nonpaged Bytes','\Memory\Pool Paged Bytes','\Memory\Committed Bytes','\Memory\Available MBytes' -ErrorAction Stop |
        Select-Object -ExpandProperty CounterSamples | ForEach-Object {
            if ($_.Path -match 'pool nonpaged') { $memCounters['pool_nonpaged_gb'] = [math]::Round($_.CookedValue / 1GB, 2) }
            elseif ($_.Path -match 'pool paged') { $memCounters['pool_paged_gb'] = [math]::Round($_.CookedValue / 1GB, 2) }
            elseif ($_.Path -match 'committed bytes') { $memCounters['committed_gb'] = [math]::Round($_.CookedValue / 1GB, 2) }
            elseif ($_.Path -match 'available mbytes') { $memCounters['available_gb'] = [math]::Round($_.CookedValue / 1024, 2) }
        }
} catch {}
$memCounters['total_gb'] = if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) } else { 0 }

# Volumes
$volumes = @(Get-Volume | Where-Object { $_.DriveLetter -and $_.Size -gt 0 } | Sort-Object DriveLetter | ForEach-Object {
    $sz = [math]::Round($_.Size / 1GB, 1)
    $fr = [math]::Round($_.SizeRemaining / 1GB, 1)
    $us = [math]::Round(($_.Size - $_.SizeRemaining) / 1GB, 1)
    $pct = [math]::Round(100.0 * ($_.Size - $_.SizeRemaining) / $_.Size, 1)
    @{
        mount = "$($_.DriveLetter):\"
        label = $_.FileSystemLabel
        fs = $_.FileSystem
        health = $_.HealthStatus
        size_gb = $sz
        used_gb = $us
        free_gb = $fr
        pct_used = $pct
    }
})

# Physical disks & USB 2.0 hub/controller detection
$usbDrives = @()
Get-PnpDevice -Class DiskDrive -PresentOnly | ForEach-Object {
    $cur = $_.InstanceId
    $chain = @()
    $onUsb2 = $false
    $isUsb = $false
    for ($d = 1; $d -le 5; $d++) {
        $p = (Get-PnpDeviceProperty -InstanceId $cur -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue).Data
        if (-not $p) { break }
        $fn = (Get-PnpDevice -InstanceId $p -ErrorAction SilentlyContinue).FriendlyName
        $chain += "$p ($fn)"
        if ($p -match '^USB\\' -or $fn -match 'USB') { $isUsb = $true }
        if ($p -match 'PID_0608' -or $fn -match 'USB 2\.0') { $onUsb2 = $true }
        $cur = $p
    }
    if ($isUsb) {
        $usbDrives += @{
            model = $_.FriendlyName
            instance_id = $_.InstanceId
            uasp = ($_.InstanceId -like 'SCSI\*')
            on_usb2_controller = $onUsb2
            parent_chain = $chain
        }
    }
}

# Wi-Fi link & Realtek LpsEn check
$wifi = @{}
$wlanOut = netsh wlan show interfaces 2>$null
if ($wlanOut) {
    foreach ($line in $wlanOut) {
        if ($line -match '^\s*SSID\s*:\s*(.+)$') { $wifi['ssid'] = $Matches[1].Trim() }
        elseif ($line -match '^\s*Band\s*:\s*(.+)$') { $wifi['band'] = $Matches[1].Trim() }
        elseif ($line -match '^\s*Channel\s*:\s*(.+)$') { $wifi['channel'] = $Matches[1].Trim() }
        elseif ($line -match '^\s*Radio type\s*:\s*(.+)$') { $wifi['radio_type'] = $Matches[1].Trim() }
        elseif ($line -match '^\s*Receive rate \(Mbps\)\s*:\s*(.+)$') { $wifi['rx_mbps'] = $Matches[1].Trim() }
        elseif ($line -match '^\s*Signal\s*:\s*(.+)$') { $wifi['signal'] = $Matches[1].Trim() }
    }
}

$wifiReg = @()
$nicClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
Get-ChildItem $nicClass -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p.DriverDesc -match '8851BE|8852BE|Realtek.*Wireless') {
        $wifiReg += @{
            reg_path = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\$($_.PSChildName)"
            driver_desc = $p.DriverDesc
            lps_en = $p.LpsEn
            pnp_capabilities = $p.PnPCapabilities
        }
    }
}

# Startup items
$startups = @(Get-CimInstance Win32_StartupCommand | ForEach-Object {
    @{ name = $_.Name; command = $_.Command; location = $_.Location }
})

# 60-day hardware & OS fault counts
$since60 = (Get-Date).AddDays(-60)
$sysEvs = @(Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$since60; Level=1,2,3} -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -match '^(disk|stornvme|WHEA-Logger|nvlddmkm|Microsoft-Windows-Kernel-Power|Volsnap|Tcpip)$' })
$appEvs = @(Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddDays(-30); Level=1,2} -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Search' -and $_.Id -in @(3602, 7042) })

$faults60 = @{
    disk_bad_blocks = ($sysEvs | Where-Object { $_.ProviderName -eq 'disk' -and $_.Id -eq 7 }).Count
    disk_io_hw_fail = ($sysEvs | Where-Object { $_.ProviderName -eq 'disk' -and $_.Id -eq 154 }).Count
    disk_io_retry   = ($sysEvs | Where-Object { $_.ProviderName -eq 'disk' -and $_.Id -eq 153 }).Count
    whea_errors     = ($sysEvs | Where-Object { $_.ProviderName -eq 'WHEA-Logger' }).Count
    nvlddmkm_errors = ($sysEvs | Where-Object { $_.ProviderName -eq 'nvlddmkm' -and $_.Id -in @(13, 153) }).Count
    kernel_power_41 = ($sysEvs | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' -and $_.Id -eq 41 }).Count
    volsnap_36      = ($sysEvs | Where-Object { $_.ProviderName -eq 'Volsnap' -and $_.Id -eq 36 }).Count
    tcpip_port_exhaustion = ($sysEvs | Where-Object { $_.ProviderName -eq 'Tcpip' -and $_.Id -in @(4231, 4266) }).Count
    wsearch_corrupt = $appEvs.Count
}

# Pending reboot & updates
$cbsPend = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$wuPend  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).PendingFileRenameOperations
$pendingUpdates = @()
try {
    $sess = New-Object -ComObject Microsoft.Update.Session
    $searcher = $sess.CreateUpdateSearcher()
    $searcher.Online = $false
    $sr = $searcher.Search("IsInstalled=0 and IsHidden=0")
    foreach ($u in $sr.Updates) {
        $pendingUpdates += @{ title = $u.Title; downloaded = [bool]$u.IsDownloaded; reboot_required = [bool]$u.RebootRequired }
    }
} catch {}

# Duplicate major app versions (e.g., Adobe 2026 + 2027)
$uninst = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
$appNames = @(Get-ItemProperty $uninst -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object -ExpandProperty DisplayName -Unique)
$byBase = @{}
foreach ($an in $appNames) {
    if ($an -match '^(.+?)\s+(202[0-9])$') {
        $base = $Matches[1].Trim(); $yr = $Matches[2]
        if (-not $byBase.ContainsKey($base)) { $byBase[$base] = @() }
        $byBase[$base] += $yr
    }
}
$dupSuites = @()
foreach ($k in $byBase.Keys) {
    $yrs = @($byBase[$k] | Sort-Object -Unique)
    if ($yrs.Count -ge 2) { $dupSuites += "$k ($($yrs -join ', '))" }
}

$powerScheme = (powercfg /getactivescheme 2>$null) -join ' '

$payload = @{
    system = @{
        os_caption = $os.Caption
        os_version = $os.Version
        uptime_hours = $uptimeHours
        power_scheme = $powerScheme.Trim()
    }
    hardware = @{
        system_manufacturer = $cs.Manufacturer
        system_model = $cs.Model
        serial_number = $prod.IdentifyingNumber
        motherboard_manufacturer = $bb.Manufacturer
        motherboard_product = $bb.Product
        bios_version = $bios.SMBIOSBIOSVersion
        bios_date = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { $null }
        cpu = $cpu.Name
    }
    ram_dimms = $dimms
    gpu = $primaryGpu
    memory = $memCounters
    volumes = $volumes
    usb_drives = $usbDrives
    wifi = $wifi
    wifi_registry = $wifiReg
    startup_items = $startups
    faults_60d = $faults60
    updates = @{
        reboot_pending = ($cbsPend -or $wuPend)
        pending_file_renames = if ($pfro) { $pfro.Count } else { 0 }
        pending_updates = $pendingUpdates
    }
    duplicate_suites = $dupSuites
}

$payload | ConvertTo-Json -Depth 6 -Compress

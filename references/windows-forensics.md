# Windows Forensic Playbook

High-signal root causes to verify from `win_probe.ps1` output before recommending cuts or fixes.

## 1. Hardware, BIOS/Firmware & Memory
- **RAM Speed vs. Spec (EXPO/XMP):** Compare `ConfiguredClockSpeed` and `ConfiguredVoltage` against the DIMM `PartNumber` (e.g., DDR5-6000/6400 kits silently running at JEDEC 4800 MT/s @ 1.1 V after an unclean crash or BIOS reset).
- **OEM Motherboard Guard:** Check `Win32_BaseBoard.Product` and `Win32_BIOS.SMBIOSBIOSVersion` for OEM suffixes (`-Y1`, `YY1`, Acer/Dell/HP/Lenovo/CyberPowerPC strings). Never flash retail motherboard BIOS images onto OEM boards; look up updates via the OEM portal using `Win32_ComputerSystemProduct.IdentifyingNumber` (Serial/SNID).
- **GPU & PCIe Link (`nvidia-smi` / AMD):** Check PCIe max link width/gen, driver age, idle temps/power, and 60-day `nvlddmkm` Event IDs `13` (SM/graphics exception) and `153` (GPU/bus reset TDR).
- **Power Plan:** Respect user preference. For Ryzen X3D/9000 note AMD's Balanced CPPC recommendation only as an informational note unless the user asks to switch.

## 2. Storage, USB Bus Topology & SMART
- **USB 2.0 Hub Bottlenecks:** Walk `DEVPKEY_Device_Parent` for every external drive. Flag drives sitting behind a USB 2.0 hub (e.g., `VID_05E3&PID_0608`) or `USB 2.0 eXtensible Host Controller`, or falling back to legacy `USBSTOR` instead of `UASP` (`SCSI\DISK`).
- **DRAM-less QLC System Drives:** Flag internal QLC NVMe OS drives above ~75% capacity carrying large pagefiles (`pagefile.sys` > 20 GB peak usage) — dynamic SLC cache collapse causes severe system stutter.
- **Hardware Disk Faults (60-Day System Log):** Flag `disk` Event IDs `7` (bad blocks), `154` (hardware I/O failure), and `153` (I/O retry). Always follow up with elevated `smartctl` (via `smartmontools`) to inspect `Reallocated_Sector_Ct`, `Current_Pending_Sector`, and `Offline_Uncorrectable` through USB SAT bridges.
- **SSD Firmware:** Identify NVMe models (Samsung Magician, WD Dashboard, Crucial Storage Executive, Lexar DiskMaster, Solidigm Synergy) so firmware can be verified.

## 3. Kernel Memory Leaks & Network Stack
- **Kernel Pool Bloat:** Normal Windows 11 Non-Paged Pool is `< 1.0 GB`. Anything `> 1.5 GB` (especially `3–6+ GB` persisting when RAM drops) signals a kernel driver leak.
  - Primary suspects: packet-filter/bandwidth shapers (`nldrv.sys` / NetLimiter), RGB/motherboard suites (Armoury Crate, iCUE, Dragon Center, GCC), network QoS bloat (`cFosSpeed`, Killer), or VPN/virtual-switch conflicts (`wintun.sys` + Hyper-V `vmsmp`).
- **Realtek Wi-Fi 6 Throttling (`RTL8851BE` / `RTL8852BE`):** Check `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\*\LpsEn`. `LpsEn != 0` causes sustained download collapse to 1–5 Mbps and ping spikes. Fix: `LpsEn = 0` and `PnPCapabilities = 24` (disables Windows NIC power-off).
- **Wi-Fi Repeater / Co-Channel Collisions:** Check `netsh wlan show interfaces` and `networks mode=bssid`. Flag `-EXT` repeaters operating on the same 5 GHz/2.4 GHz channel as a mesh router (e.g., eero TrueMesh) and check `WLAN-AutoConfig` Event IDs `11004`/`8003` for recurring dropouts.
- **Ephemeral Port Exhaustion:** Flag `Tcpip` Event IDs `4231` (TCP) and `4266` (UDP), plus Hyper-V/WSL excluded port range shrinkage.

## 4. OS Corruption, Bloat & Updates
- **Shadow Copy Thrashing (`Volsnap 36` / `VSS 8193`):** Aborted shadow copies cause `SrTasks` memory/disk spikes. Fix: `vssadmin resize shadowstorage /for=C: /on=C: /maxsize=20GB`.
- **Corrupt Search Index (`Microsoft-Windows-Search` `7042` / `3602`):** Causes `SearchIndexer` RAM/disk churn. Fix: stop `WSearch`, set `SetupCompletedSuccessfully = 0`, restart `WSearch`.
- **Pending Reboots & Staged Upgrades:** Check `CBS\RebootPending`, `WindowsUpdate\RebootRequired`, `PendingFileRenameOperations`, and `Microsoft.Update.Session`. **Never** delete `SoftwareDistribution\Download` when an OS upgrade (e.g., 25H2/26H2) is staged.
- **Pure Bloat / OEM Telemetry / Duplicate Suites:** Flag CCleaner, Wondershare NativePush, OEM telemetry (`Acer UEIP`/`UBTService`, Dell SupportAssist bloat, HP telemetry), redundant auto-updater services, and side-by-side duplicate major creative suites (e.g., Adobe 2026 + 2027). Always confirm before uninstalling user-facing apps.

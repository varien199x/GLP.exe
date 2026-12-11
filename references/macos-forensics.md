# macOS Forensic Playbook

High-signal root causes to verify from `mac_probe.sh` output before recommending cuts or fixes.

## 1. Hardware, Firmware & Thermals
- **Chip & Memory Pressure:** Check `sysctl hw.model`, Apple Silicon vs. Intel (`uname -m`), `memory_pressure`, swap usage (`sysctl vm.swapusage`), and compressed memory (`vm_stat`). Sustained swap > 4 GB on 16 GB unified memory causes heavy SSD wear and UI stutter.
- **Firmware & macOS Updates:** Check `sw_vers` and `softwareupdate --list` (Apple Silicon System Firmware / iBoot updates ship bundled with macOS point releases). Check `system_profiler SPNVMeDataType` for internal SSD SMART status (`Verified` vs. `Failing`) and percentage used.
- **Battery / Thermal Throttling:** On MacBooks, check `pmset -g therm` (CPU speed limit < 100%) and battery cycle count / condition (`system_profiler SPPowerDataType`).

## 2. Storage Bloat & APFS Traps
- **APFS Local Time Machine Snapshots:** Hidden snapshots can lock 50–200+ GB of "purgeable" space on `Macintosh HD`. Inspect with `tmutil listlocalsnapshots /` and interview the user before thinning (`tmutil thinlocalsnapshots / <bytes> 4`).
- **Developer & Creative Weight (`REVIEW` / `ASK`):**
  - `~/Library/Developer/Xcode/DerivedData` and `~/Library/Developer/Xcode/Archives`
  - `~/Library/Developer/CoreSimulator` (old iOS/watchOS simulator runtimes often eat 20–60 GB)
  - `~/Library/Caches/Homebrew`, `~/.npm`, `~/.cache/uv`, `~/.cargo`, `~/Library/Caches/pip`
  - `~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw` (uncompacted Docker disk image)
  - `~/Library/Application Support/Adobe/Common/Media Cache Files`
  - `~/Library/Application Support/MobileSync/Backup` (old iOS device backups — **always ask before touching!**)
- **Diagnostic & Crash Junk (`SAFE`):** `~/Library/Logs/DiagnosticReports`, `/Library/Logs/DiagnosticReports`, stale `/tmp` & `$TMPDIR` files.

## 3. Background Drag: LaunchAgents, LaunchDaemons & System Extensions
- **User & System Launch Items:** Audit `~/Library/LaunchAgents`, `/Library/LaunchAgents`, and `/Library/LaunchDaemons` (`launchctl list`). Flag orphaned plists whose target binary no longer exists (`ProgramArguments` points to a missing path) and heavy OEM/updater daemons (Adobe GC Invoker/CCXProcess, Google Keystone, Dropbox updater, Zoom daemon, Microsoft AutoUpdate).
- **System Extensions & VPN/Filter Conflicts:** Check `systemextensionsctl list` and `scutil --nc list`. Multiple active Network Extensions (VPNs + Little Snitch + Lulu + corporate EDR) frequently trigger `mDNSResponder` stalls and Wi-Fi latency spikes.
- **Disable cleanly & reversibly:** Use `launchctl bootout gui/$(id -u) <plist>` and move the plist into `~/.glp/snapshots/<id>/` rather than permanently deleting it.

## 4. Spotlight, Network & PATH Hygiene
- **Runaway Spotlight (`mds` / `mds_stores`):** High sustained CPU/disk from `mds_stores` usually indicates a corrupt Spotlight index or indexing massive `node_modules`/external drives. Verify with `mdutil -s /`; rebuild cleanly with `sudo mdutil -E /` only if confirmed stuck.
- **Wi-Fi Link Quality:** Inspect `system_profiler SPAirPortDataType` or `wdutil info` for RSSI, noise, channel width, MCS/PHY rate, and co-channel congestion. Flag low RSSI (`< -70 dBm`), 2.4 GHz fallback, or DNS stalls (`scutil --dns`).
- **Shell & PATH Hygiene:** Check duplicate/dead directories in `$PATH`, slow shell startup hooks (e.g., eager `nvm`/`conda` init in `~/.zshrc`), and outdated Homebrew packages (`brew outdated`).

# Linux Forensic Playbook

High-signal root causes to verify from `linux_probe.sh` output before recommending cuts or fixes.

## 1. Hardware, Firmware & Kernel Health
- **Firmware (`fwupd`):** Check `fwupdmgr get-devices` / `fwupdmgr get-updates` (LVFS delivers UEFI BIOS, NVMe, Thunderbolt, and dock firmware safely on supported Linux systems). Check DMI BIOS version/date (`/sys/class/dmi/id/bios_*`) and RAM speed (`dmidecode -t memory` when root).
- **Kernel & Hardware Faults (`dmesg` / `journalctl`):** Scan `journalctl -p err -b` and `dmesg -T --level=err,crit` for:
  - NVMe / SATA I/O resets, `blk_update_request: I/O error`, `EXT4-fs error`, `BTRFS error`
  - `MCE` / `EDAC` / `AER` PCIe hardware errors
  - GPU resets (`amdgpu`, `NVRM: Xid`, `i915` hang)
  - `oom-killer` / `Out of memory` events
- **SMART & NVMe Health:** Run `smartctl -H -A` or `nvme smart-log` (when root) to verify `percentage_used`, `media_errors`, `reallocated_sectors`, and temperatures. Check `lsusb -t` for external storage drives negotiated at `480M` (USB 2.0) instead of `5000M`/`10000M` (USB 3.x).

## 2. Boot, Systemd & Background Bloat
- **Boot & Service Bottlenecks:** Inspect `systemd-analyze` and `systemd-analyze blame` + `systemctl --failed` + `systemctl --user --failed`.
- **Disabled vs. Masked Units:** Back up unit enablement state in the rollback manifest before running `systemctl disable --now <unit>`. Never disable core display/network/security units without explicit confirmation.
- **Memory & Swap Pressure:** Check `/proc/meminfo` (`MemAvailable`, `Slab`, `SUnreclaim`, `SwapTotal`, `SwapFree`) and `zramctl`. High `SUnreclaim` (> 2 GB) indicates a kernel slab/dentry leak. Check `vm.swappiness` and whether swap is thrashing on an HDD.

## 3. Storage, Logs, Packages & Containers
- **Systemd Journal Bloat (`SAFE`):** Check `journalctl --disk-usage`. Uncapped journals often grow to 2–10+ GB; reclaim safely with `sudo journalctl --vacuum-size=200M` (or `--vacuum-time=14d`).
- **Package Manager Weight (`SAFE` / `REVIEW`):**
  - Debian/Ubuntu: `apt-get autoremove --dry-run`, `/var/cache/apt/archives` size
  - Arch: `/var/cache/pacman/pkg` (`paccache -rk2`), orphaned packages (`pacman -Qdtq`)
  - Fedora/RHEL: `dnf autoremove`, `/var/cache/dnf`
  - **Snap disabled revisions (`REVIEW`):** Snap retains old disabled revisions in `/var/lib/snapd/snaps` eating gigabytes.
  - **Flatpak unused runtimes (`SAFE`):** `flatpak uninstall --unused`
  - **Old Kernels (`/boot`):** Flag `/boot` > 80% full from accumulated old kernels (keep at least current + 1 fallback kernel!).
- **Container & Dev Bloat (`REVIEW` / `ASK`):**
  - Docker (`/var/lib/docker`, `docker system df`): dangling images, build cache, stopped containers (**never prune volumes automatically without asking!**)
  - Podman (`~/.local/share/containers`), `~/.cache` (`pip`, `uv`, `huggingface`, `npm`, `yarn`, `cargo`, `go-build`), old `node_modules` and `target/` directories.

## 4. Network, DNS & PATH Hygiene
- **Wi-Fi & NIC:** Inspect `iw dev <iface> link` (signal dBm, tx/rx bitrate, freq), `ethtool <iface>` (negotiated 100M vs 1000M/2500M link, RX/TX errors/drops in `ip -s link`), and `resolvectl status` / `/etc/resolv.conf` for slow or misconfigured DNS.
- **CPU Governor & Power:** Check `/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor` and `powerprofilesctl get` — note mismatches without overriding explicit user preference.
- **PATH & Shell Hygiene:** Flag dead or duplicate `$PATH` entries and broken symlinks in `~/.local/bin`.

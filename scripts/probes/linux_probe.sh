#!/usr/bin/env bash
# GLP.exe — Read-only Linux forensic probe (zero third-party dependencies).
# Emits structured JSON to stdout using standard Linux procfs/sysfs/systemd + python3.
set -euo pipefail

python3 - <<'PY'
import json, os, re, shutil, subprocess
from pathlib import Path

def run(cmd, timeout=15):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.stdout.strip()
    except Exception:
        return ""

def read_text(p):
    try:
        return Path(p).read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return ""

# OS & DMI hardware/BIOS
os_release = read_text("/etc/os-release")
pretty_os = ""
for ln in os_release.splitlines():
    if ln.startswith("PRETTY_NAME="):
        pretty_os = ln.split("=", 1)[1].strip('"')
        break

uptime_raw = read_text("/proc/uptime").split()
uptime_hours = round(float(uptime_raw[0]) / 3600.0, 1) if uptime_raw else 0.0

cpu_model = ""
for ln in read_text("/proc/cpuinfo").splitlines():
    if ln.lower().startswith("model name"):
        cpu_model = ln.split(":", 1)[1].strip()
        break

# Memory & Kernel Slab
meminfo = {}
for ln in read_text("/proc/meminfo").splitlines():
    parts = ln.split()
    if len(parts) >= 2:
        meminfo[parts[0].rstrip(":")] = int(parts[1])  # kB

total_gb = round(meminfo.get("MemTotal", 0) / (1024 * 1024), 2)
avail_gb = round(meminfo.get("MemAvailable", 0) / (1024 * 1024), 2)
swap_used_mb = round((meminfo.get("SwapTotal", 0) - meminfo.get("SwapFree", 0)) / 1024.0, 1)
slab_unrec_mb = round(meminfo.get("SUnreclaim", 0) / 1024.0, 1)

# Volumes via df -kP
volumes = []
seen_devs = set()
for line in run(["df", "-kP", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay"]).splitlines()[1:]:
    parts = line.split()
    if len(parts) >= 6:
        dev = parts[0]
        if dev in seen_devs:
            continue
        seen_devs.add(dev)
        total_kb, used_kb, avail_kb = int(parts[1]), int(parts[2]), int(parts[3])
        mount = " ".join(parts[5:])
        pct = round(100.0 * used_kb / total_kb, 1) if total_kb > 0 else 0.0
        volumes.append({
            "device": dev,
            "mount": mount,
            "size_gb": round(total_kb / (1024 * 1024), 1),
            "used_gb": round(used_kb / (1024 * 1024), 1),
            "free_gb": round(avail_kb / (1024 * 1024), 1),
            "pct_used": pct,
        })

# systemd journal usage, failed units, enabled user autostart
journal_mb = 0.0
if shutil.which("journalctl"):
    j_out = run(["journalctl", "--disk-usage"])
    m = re.search(r"([0-9.]+)\s*([KMG])", j_out)
    if m:
        v, u = float(m.group(1)), m.group(2)
        journal_mb = v * 1024.0 if u == "G" else (v / 1024.0 if u == "K" else v)

failed_units = []
if shutil.which("systemctl"):
    fu = run(["systemctl", "--failed", "--no-legend", "--plain"])
    failed_units = [ln.split()[0] for ln in fu.splitlines() if ln.strip()]

startup_items = []
autostart_dir = Path.home() / ".config/autostart"
if autostart_dir.exists():
    for f in sorted(autostart_dir.glob("*.desktop")):
        startup_items.append({"name": f.stem, "path": str(f), "kind": "xdg_autostart"})
if shutil.which("systemctl"):
    user_units = run(["systemctl", "--user", "list-unit-files", "--state=enabled", "--no-legend", "--plain"])
    for ln in user_units.splitlines():
        if ln.strip():
            startup_items.append({"name": ln.split()[0], "kind": "systemd_user"})

# Kernel hardware/storage/GPU errors from dmesg or journalctl
dmesg_hw = []
if shutil.which("journalctl"):
    j_err = run(["journalctl", "-k", "-p", "err", "-b", "--no-pager", "-n", "40"])
    for ln in j_err.splitlines():
        if re.search(r"I/O error|NVRM: Xid|MCE|AER|EXT4-fs error|BTRFS error|oom-killer|blk_update_request|amdgpu.*reset", ln, re.I):
            dmesg_hw.append(ln.strip()[:200])

# CPU governor & fwupd check
gov = read_text("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
fwupd_avail = bool(shutil.which("fwupdmgr"))

payload = {
    "system": {
        "os_pretty": pretty_os,
        "kernel": run(["uname", "-r"]),
        "uptime_hours": uptime_hours,
        "cpu_governor": gov,
    },
    "hardware": {
        "board_vendor": read_text("/sys/class/dmi/id/board_vendor"),
        "board_name": read_text("/sys/class/dmi/id/board_name"),
        "bios_version": read_text("/sys/class/dmi/id/bios_version"),
        "bios_date": read_text("/sys/class/dmi/id/bios_date"),
        "cpu": cpu_model,
        "fwupdmgr_available": fwupd_avail,
    },
    "memory": {
        "total_gb": total_gb,
        "available_gb": avail_gb,
        "swap_used_mb": swap_used_mb,
        "slab_unreclaim_mb": slab_unrec_mb,
    },
    "volumes": volumes,
    "journald_mb": round(journal_mb, 1),
    "failed_units": failed_units,
    "startup_items": startup_items,
    "dmesg_hw_errors": dmesg_hw[:15],
}
print(json.dumps(payload))
PY

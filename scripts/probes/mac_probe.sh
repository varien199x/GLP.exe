#!/usr/bin/env bash
# GLP.exe — Read-only macOS forensic probe (zero third-party dependencies).
# Emits structured JSON to stdout using built-in macOS utilities + python3.
set -euo pipefail

python3 - <<'PY'
import json, os, plistlib, re, shutil, subprocess
from pathlib import Path

def run(cmd, timeout=15):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.stdout.strip()
    except Exception:
        return ""

# System & hardware
os_ver = run(["sw_vers", "-productVersion"])
os_build = run(["sw_vers", "-buildVersion"])
model = run(["sysctl", "-n", "hw.model"])
cpu = run(["sysctl", "-n", "machdep.cpu.brand_string"]) or run(["sysctl", "-n", "hw.machine"])
mem_bytes = int(run(["sysctl", "-n", "hw.memsize"]) or 0)

# Swap & memory pressure
swap_raw = run(["sysctl", "-n", "vm.swapusage"])
swap_used_mb = 0.0
m = re.search(r"used\s*=\s*([0-9.]+)([MG])", swap_raw)
if m:
    val = float(m.group(1))
    swap_used_mb = val * 1024.0 if m.group(2) == "G" else val
pressure_raw = run(["memory_pressure", "-Q"])
pressure = "unknown"
for line in pressure_raw.splitlines():
    if "System-wide memory free percentage" in line:
        pressure = line.strip()
        break

# Volumes via df -k
volumes = []
df_out = run(["df", "-k", "/"])
for line in df_out.splitlines()[1:]:
    parts = line.split()
    if len(parts) >= 9:
        total_kb, used_kb, avail_kb = int(parts[1]), int(parts[2]), int(parts[3])
        mount = " ".join(parts[8:])
        pct = round(100.0 * used_kb / total_kb, 1) if total_kb > 0 else 0.0
        volumes.append({
            "mount": mount,
            "size_gb": round(total_kb / (1024 * 1024), 1),
            "used_gb": round(used_kb / (1024 * 1024), 1),
            "free_gb": round(avail_kb / (1024 * 1024), 1),
            "pct_used": pct,
        })

# APFS local snapshots
snaps_raw = run(["tmutil", "listlocalsnapshots", "/"])
apfs_snaps = [ln.strip() for ln in snaps_raw.splitlines() if "com.apple.TimeMachine" in ln]

# LaunchAgents & orphaned plist check
startup_items = []
orphaned = []
agent_dirs = [
    Path.home() / "Library/LaunchAgents",
    Path("/Library/LaunchAgents"),
    Path("/Library/LaunchDaemons"),
]
for d in agent_dirs:
    if not d.exists():
        continue
    for plist_path in sorted(d.glob("*.plist")):
        label = plist_path.stem
        prog = None
        try:
            with plist_path.open("rb") as fh:
                pl = plistlib.load(fh)
            label = pl.get("Label", label)
            pa = pl.get("ProgramArguments") or []
            prog = pl.get("Program") or (pa[0] if pa else None)
        except Exception:
            pass
        startup_items.append({"name": label, "path": str(plist_path), "program": prog})
        if prog and prog.startswith("/") and not Path(prog).exists():
            orphaned.append(f"{label} -> missing {prog}")

# Spotlight status & Homebrew outdated count
spotlight = run(["mdutil", "-s", "/"])
brew_outdated = []
if shutil.which("brew"):
    bo = run(["brew", "outdated", "--quiet"], timeout=20)
    brew_outdated = [x.strip() for x in bo.splitlines() if x.strip()]

# Thermal throttling (MacBooks)
therm = run(["pmset", "-g", "therm"])

payload = {
    "system": {
        "os_version": os_ver,
        "os_build": os_build,
        "spotlight_status": spotlight,
        "thermal_status": therm,
    },
    "hardware": {
        "model": model,
        "cpu": cpu,
        "ram_gb": round(mem_bytes / (1024**3), 1) if mem_bytes else 0,
    },
    "memory": {
        "total_gb": round(mem_bytes / (1024**3), 1) if mem_bytes else 0,
        "swap_used_mb": round(swap_used_mb, 1),
        "pressure": pressure,
    },
    "volumes": volumes,
    "apfs_local_snapshots": apfs_snaps,
    "startup_items": startup_items,
    "orphaned_launch_agents": orphaned,
    "updates": {
        "brew_outdated_count": len(brew_outdated),
        "brew_outdated_sample": brew_outdated[:20],
    },
}
print(json.dumps(payload))
PY

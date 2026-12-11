#!/usr/bin/env python3
"""GLP.exe — Zero-dependency forensic system debloat & lean-out engine.

Cross-platform (Windows, macOS, Linux) stdlib-only CLI designed for any AI coding
agent or human operator:
  scan     - Read-only baseline weigh-in (native OS probe + storage/cache/PATH audit)
  folders  - Deep folder weigh-in & risk classification for interactive user triage
  plan     - Generate an auditable, dry-run action plan JSON from a scan
  apply    - Execute approved plan items with automatic rollback snapshots
  undo     - Reverse changes recorded in a rollback snapshot
  weigh-in - Compare before/after scans and print verified deltas
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "0.1.0"
REPO_ROOT = Path(__file__).resolve().parent.parent
PROBES_DIR = Path(__file__).resolve().parent / "probes"
GLP_HOME = Path.home() / ".glp"
SCANS_DIR = GLP_HOME / "scans"
PLANS_DIR = GLP_HOME / "plans"
SNAPSHOTS_DIR = GLP_HOME / "snapshots"


# ---------------------------------------------------------------------------
# Helpers & Safety Guards
# ---------------------------------------------------------------------------

def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def timestamp_slug() -> str:
    return dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def host_os() -> str:
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        return "windows"
    if sys_name == "darwin":
        return "macos"
    return "linux"


def is_elevated() -> bool:
    os_name = host_os()
    if os_name == "windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def human_bytes(num_bytes: int) -> str:
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def _protected_roots() -> List[Path]:
    home = Path.home().resolve()
    roots = [home, Path("/").resolve()]
    os_name = host_os()
    if os_name == "windows":
        sys_drive = Path(os.environ.get("SystemDrive", "C:") + "\\")
        for rel in (
            "",
            "Windows",
            "Windows\\System32",
            "Program Files",
            "Program Files (x86)",
            "Users",
            "ProgramData",
        ):
            p = (sys_drive / rel).resolve()
            roots.append(p)
        # Also protect all drive roots A:\ .. Z:\
        for drive in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            dp = Path(f"{drive}:\\")
            if dp.exists():
                roots.append(dp.resolve())
    elif os_name == "macos":
        for p in ("/System", "/usr", "/bin", "/sbin", "/etc", "/Library", "/Applications", "/Users", "/private"):
            roots.append(Path(p).resolve())
    else:
        for p in ("/usr", "/bin", "/sbin", "/etc", "/lib", "/lib64", "/var", "/boot", "/home", "/root", "/opt"):
            roots.append(Path(p).resolve())
    return roots


def is_protected_path(target: Path) -> bool:
    """Return True if target is a protected OS/system/home root that must never be deleted."""
    try:
        resolved = target.expanduser().resolve()
    except Exception:
        return True
    for root in _protected_roots():
        if resolved == root:
            return True
    # Protect direct children of /System or C:\Windows\System32
    s = str(resolved).lower()
    if host_os() == "windows":
        win_dir = str(Path(os.environ.get("WINDIR", r"C:\Windows")).resolve()).lower()
        if s == win_dir or s.startswith(win_dir + "\\system32") or s.startswith(win_dir + "\\syswow64"):
            return True
    elif host_os() == "macos":
        if s.startswith("/system/"):
            return True
    else:
        for prefix in ("/usr/", "/bin/", "/sbin/", "/etc/", "/lib/", "/boot/"):
            if s.startswith(prefix):
                return True
    return False


# ---------------------------------------------------------------------------
# Fast Filesystem Sizing & Risk Classification
# ---------------------------------------------------------------------------

def dir_stats(path: Path, max_files: int = 200_000, timeout_sec: float = 15.0) -> Dict[str, Any]:
    """Compute recursive byte size, file count, and newest mtime safely without following symlinks."""
    total_bytes = 0
    file_count = 0
    newest_mtime = 0.0
    truncated = False
    deadline = time.monotonic() + timeout_sec

    if not path.exists():
        return {"exists": False, "bytes": 0, "files": 0, "newest_mtime": None, "age_days": None, "truncated": False}

    if path.is_file() and not path.is_symlink():
        try:
            st = path.stat()
            age = (time.time() - st.st_mtime) / 86400.0
            return {
                "exists": True,
                "bytes": st.st_size,
                "files": 1,
                "newest_mtime": dt.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                "age_days": round(age, 1),
                "truncated": False,
            }
        except OSError:
            return {"exists": True, "bytes": 0, "files": 0, "newest_mtime": None, "age_days": None, "truncated": False}

    stack = [path]
    while stack:
        if time.monotonic() > deadline or file_count >= max_files:
            truncated = True
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        else:
                            st = entry.stat(follow_symlinks=False)
                            total_bytes += st.st_size
                            file_count += 1
                            if st.st_mtime > newest_mtime:
                                newest_mtime = st.st_mtime
                            if file_count >= max_files:
                                truncated = True
                                break
                    except OSError:
                        continue
        except OSError:
            continue

    age_days = round((time.time() - newest_mtime) / 86400.0, 1) if newest_mtime > 0 else None
    newest_iso = dt.datetime.fromtimestamp(newest_mtime).isoformat(timespec="seconds") if newest_mtime > 0 else None
    return {
        "exists": True,
        "bytes": total_bytes,
        "files": file_count,
        "newest_mtime": newest_iso,
        "age_days": age_days,
        "truncated": truncated,
    }


def known_cache_targets(os_name: str) -> List[Dict[str, Any]]:
    """Return curated SAFE and REVIEW cache/junk targets per OS."""
    home = Path.home()
    targets: List[Dict[str, Any]] = []

    if os_name == "windows":
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local"))
        roaming = Path(os.environ.get("APPDATA", home / "AppData/Roaming"))
        temp_dir = Path(os.environ.get("TEMP", local / "Temp"))
        windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        progdata = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        targets.extend([
            {"label": "User Temp", "path": temp_dir, "risk": "SAFE", "mode": "clean_stale", "min_age_days": 1, "requires_admin": False, "note": "Stale user temporary files older than 24h."},
            {"label": "Local CrashDumps", "path": local / "CrashDumps", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "App crash dump files."},
            {"label": "Windows Temp", "path": windir / "Temp", "risk": "SAFE", "mode": "clean_stale", "min_age_days": 1, "requires_admin": True, "note": "System temporary files older than 24h."},
            {"label": "WER ReportArchive", "path": progdata / "Microsoft/Windows/WER/ReportArchive", "risk": "SAFE", "mode": "clean_all", "requires_admin": True, "note": "Historical Windows Error Reporting archives."},
            {"label": "Plex Old Update Installers", "path": local / "Plex Media Server/Updates", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Already-applied Plex installer binaries."},
            {"label": "pip Cache", "path": local / "pip/cache", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable Python pip download cache."},
            {"label": "uv Cache", "path": local / "uv/cache", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Python uv wheel/package cache (re-downloads if cleared)."},
            {"label": "npm Cache", "path": local / "npm-cache", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable npm package cache."},
            {"label": "NVIDIA DXCache", "path": local / "NVIDIA/DXCache", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Compiled DirectX shaders (rebuilds on game/app launch)."},
            {"label": "Adobe Media Cache", "path": roaming / "Adobe/Common/Media Cache Files", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Adobe Premiere/After Effects media cache (confirm no active render)."},
            {"label": "HuggingFace Hub Cache", "path": home / ".cache/huggingface", "risk": "ASK", "mode": "remove", "requires_admin": False, "note": "Downloaded ML model weights — ask before touching!"},
            {"label": "Docker Desktop WSL Data", "path": local / "Docker/wsl", "risk": "ASK", "mode": "inspect_only", "requires_admin": False, "note": "Docker VM disk image — prune via docker system prune, never delete directly."},
        ])
    elif os_name == "macos":
        lib = home / "Library"
        targets.extend([
            {"label": "User DiagnosticReports", "path": lib / "Logs/DiagnosticReports", "risk": "SAFE", "mode": "clean_stale", "min_age_days": 3, "requires_admin": False, "note": "Old macOS app crash reports."},
            {"label": "System DiagnosticReports", "path": Path("/Library/Logs/DiagnosticReports"), "risk": "SAFE", "mode": "clean_stale", "min_age_days": 3, "requires_admin": True, "note": "Old system crash reports."},
            {"label": "Homebrew Cache", "path": lib / "Caches/Homebrew", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Old Homebrew downloaded bottles/tarballs."},
            {"label": "pip Cache", "path": lib / "Caches/pip", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable Python pip cache."},
            {"label": "npm Cache", "path": home / ".npm/_cacache", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable npm cache."},
            {"label": "uv Cache", "path": home / ".cache/uv", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Python uv cache."},
            {"label": "Xcode DerivedData", "path": lib / "Developer/Xcode/DerivedData", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Xcode intermediate build artifacts (rebuilds on next compile)."},
            {"label": "Xcode CoreSimulator", "path": lib / "Developer/CoreSimulator", "risk": "ASK", "mode": "inspect_only", "requires_admin": False, "note": "iOS/watchOS simulator runtimes — prune via xcrun simctl delete unavailable."},
            {"label": "Adobe Media Cache", "path": lib / "Application Support/Adobe/Common/Media Cache Files", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Adobe media cache."},
            {"label": "iOS MobileSync Backups", "path": lib / "Application Support/MobileSync/Backup", "risk": "ASK", "mode": "inspect_only", "requires_admin": False, "note": "Local iPhone/iPad backups — ALWAYS ask user before touching!"},
            {"label": "HuggingFace Hub Cache", "path": home / ".cache/huggingface", "risk": "ASK", "mode": "remove", "requires_admin": False, "note": "Downloaded ML model weights — ask before touching!"},
            {"label": "Docker Raw Disk", "path": lib / "Containers/com.docker.docker/Data/vms", "risk": "ASK", "mode": "inspect_only", "requires_admin": False, "note": "Docker Desktop VM disk — prune via docker system prune."},
        ])
    else:  # linux
        cache = Path(os.environ.get("XDG_CACHE_HOME", home / ".cache"))
        targets.extend([
            {"label": "User pip Cache", "path": cache / "pip", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable Python pip cache."},
            {"label": "User npm Cache", "path": home / ".npm/_cacache", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable npm cache."},
            {"label": "User uv Cache", "path": cache / "uv", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Python uv cache."},
            {"label": "Thumbnail Cache", "path": cache / "thumbnails", "risk": "SAFE", "mode": "clean_all", "requires_admin": False, "note": "Desktop file-manager thumbnails."},
            {"label": "Core Dumps (/var/lib/systemd/coredump)", "path": Path("/var/lib/systemd/coredump"), "risk": "SAFE", "mode": "clean_stale", "min_age_days": 3, "requires_admin": True, "note": "Stale systemd crash coredumps."},
            {"label": "APT Archive Cache", "path": Path("/var/cache/apt/archives"), "risk": "SAFE", "mode": "inspect_only", "requires_admin": True, "note": "Clean via apt-get clean (only when no upgrade pending)."},
            {"label": "Go Build Cache", "path": cache / "go-build", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable Go compiler cache."},
            {"label": "Cargo Registry Cache", "path": home / ".cargo/registry/cache", "risk": "REVIEW", "mode": "clean_all", "requires_admin": False, "note": "Rebuildable Rust crate cache."},
            {"label": "HuggingFace Hub Cache", "path": cache / "huggingface", "risk": "ASK", "mode": "remove", "requires_admin": False, "note": "Downloaded ML model weights — ask before touching!"},
            {"label": "Docker Root (/var/lib/docker)", "path": Path("/var/lib/docker"), "risk": "ASK", "mode": "inspect_only", "requires_admin": True, "note": "Docker images/containers — prune via docker system df / prune."},
        ])

    return targets


def audit_path_env() -> Dict[str, Any]:
    """Audit PATH for dead/missing directories and duplicate entries."""
    raw = os.environ.get("PATH", "")
    sep = os.pathsep
    entries = [e for e in raw.split(sep) if e.strip()]
    seen: Dict[str, int] = {}
    duplicates: List[str] = []
    dead: List[str] = []
    norm_case = host_os() == "windows"

    for e in entries:
        key = os.path.normpath(e.strip().strip('"'))
        cmp_key = key.lower() if norm_case else key
        if cmp_key in seen:
            duplicates.append(e)
        else:
            seen[cmp_key] = 1
            if not Path(key).exists():
                dead.append(e)

    return {
        "total_entries": len(entries),
        "dead_entries": dead,
        "duplicate_entries": duplicates,
    }


def classify_folder(path: Path) -> Tuple[str, str]:
    """Infer risk tier (SAFE, REVIEW, ASK) and category for any directory."""
    name = path.name.lower()
    full = str(path).lower().replace("\\", "/")

    if name in ("temp", "tmp", "crashdumps", "thumbnails", "reportarchive", "diagnosticreports"):
        return "SAFE", "ephemeral_cache"
    if name in ("node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", "deriveddata", "target", ".gradle", ".parcel-cache", ".next", ".turbo"):
        return "REVIEW", "build_artifact"
    if "cache" in name or "/caches/" in full or "/.cache/" in full:
        if any(k in full for k in ("huggingface", "ollama", "lmstudio", "comfy", "models", "checkpoints")):
            return "ASK", "ml_models"
        return "REVIEW", "app_cache"
    if name in ("downloads", "desktop", "documents", "pictures", "videos", "movies", "music", "torrents", "backups"):
        return "ASK", "user_data"
    return "ASK", "directory"


def scan_heavy_folders(root: Path, min_mb: int = 250, top_n: int = 30, max_depth: int = 2, budget_sec: float = 12.0) -> List[Dict[str, Any]]:
    """Find heavy directories under root >= min_mb for interactive user triage."""
    min_bytes = min_mb * 1024 * 1024
    results: List[Dict[str, Any]] = []
    root = root.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        return results

    candidates: List[Path] = []
    try:
        with os.scandir(root) as it:
            for entry in it:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                p = Path(entry.path)
                # Skip noisy OS virtual/protected dirs (AppData caches are scanned explicitly via known_cache_targets)
                if p.name.lower() in ("$recycle.bin", "system volume information", "windows", "proc", "sys", "dev", "run", "appdata"):
                    continue
                candidates.append(p)
                if max_depth >= 2 and p.name.lower() in ("downloads", "documents", "desktop", ".cache", "projects", "repos", "dev"):
                    try:
                        with os.scandir(p) as sub_it:
                            for sub in sub_it:
                                if not sub.is_symlink() and sub.is_dir(follow_symlinks=False):
                                    candidates.append(Path(sub.path))
                    except OSError:
                        pass
    except OSError:
        return results

    overall_deadline = time.monotonic() + budget_sec
    for cand in candidates:
        remaining = overall_deadline - time.monotonic()
        if remaining <= 0.2:
            break
        st = dir_stats(cand, max_files=80_000, timeout_sec=min(2.5, remaining))
        if st["bytes"] >= min_bytes:
            risk, category = classify_folder(cand)
            results.append({
                "path": str(cand),
                "bytes": st["bytes"],
                "size_human": human_bytes(st["bytes"]),
                "files": st["files"],
                "newest_mtime": st["newest_mtime"],
                "age_days": st["age_days"],
                "truncated": st["truncated"],
                "risk": risk,
                "category": category,
                "protected": is_protected_path(cand),
            })

    results.sort(key=lambda r: r["bytes"], reverse=True)
    return results[:top_n]


# ---------------------------------------------------------------------------
# Native OS Probe Runner
# ---------------------------------------------------------------------------

def run_native_probe(os_name: str, timeout_sec: int = 90) -> Dict[str, Any]:
    """Execute the OS-specific read-only probe script and parse its JSON payload."""
    if os_name == "windows":
        probe = PROBES_DIR / "win_probe.ps1"
        cmd = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(probe)]
    elif os_name == "macos":
        probe = PROBES_DIR / "mac_probe.sh"
        cmd = ["bash", str(probe)]
    else:
        probe = PROBES_DIR / "linux_probe.sh"
        cmd = ["bash", str(probe)]

    if not probe.exists():
        return {"error": f"Probe script missing: {probe}"}

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return {"error": f"Probe timed out after {timeout_sec}s"}
    except Exception as exc:
        return {"error": f"Probe launch failed: {exc}"}

    raw = proc.stdout.strip()
    # Extract JSON payload cleanly in case any shell hook emitted preamble lines
    start_idx = raw.find("{")
    end_idx = raw.rfind("}")
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        return {
            "error": "Probe did not emit valid JSON",
            "returncode": proc.returncode,
            "stdout_tail": raw[-500:],
            "stderr_tail": proc.stderr.strip()[-500:],
        }

    try:
        return json.loads(raw[start_idx : end_idx + 1])
    except json.JSONDecodeError as exc:
        return {
            "error": f"JSON parse error: {exc}",
            "stdout_tail": raw[start_idx : start_idx + 500],
            "stderr_tail": proc.stderr.strip()[-500:],
        }


# ---------------------------------------------------------------------------
# Deterministic Forensic Findings Engine (Cross-OS)
# ---------------------------------------------------------------------------

def analyze_findings(scan_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Analyze probe + filesystem + PATH data into ranked forensic findings."""
    findings: List[Dict[str, Any]] = []
    os_name = scan_data.get("os", "")
    probe = scan_data.get("probe", {}) or {}
    caches = scan_data.get("caches", []) or []
    path_audit = scan_data.get("path_audit", {}) or {}

    def add(severity: str, category: str, title: str, evidence: str, recommendation: str) -> None:
        findings.append({
            "severity": severity,
            "category": category,
            "title": title,
            "evidence": evidence,
            "recommendation": recommendation,
        })

    # 1. Cross-OS PATH hygiene
    dead_paths = path_audit.get("dead_entries", [])
    dup_paths = path_audit.get("duplicate_entries", [])
    if dead_paths or dup_paths:
        add(
            "MEDIUM" if len(dead_paths) >= 3 else "INFO",
            "environment",
            f"PATH bloat: {len(dead_paths)} dead and {len(dup_paths)} duplicate entries",
            f"Dead: {dead_paths[:5]} | Duplicates: {dup_paths[:5]}",
            "Prune non-existent and duplicate directories from user PATH (backed up first).",
        )

    # 2. Cross-OS Safe cache weight
    safe_bytes = sum(c["bytes"] for c in caches if c.get("risk") == "SAFE")
    if safe_bytes >= 500 * 1024 * 1024:
        add(
            "HIGH" if safe_bytes >= 5 * 1024**3 else "MEDIUM",
            "storage",
            f"{human_bytes(safe_bytes)} of SAFE ephemeral junk detected",
            ", ".join(f"{c['label']} ({c['size_human']})" for c in caches if c.get("risk") == "SAFE" and c["bytes"] > 50 * 1024**2),
            "Batch-clean SAFE temp, crash dump, and package caches after confirmation.",
        )

    # 3. Cross-OS disk fullness
    for vol in probe.get("volumes", []) or []:
        pct_used = vol.get("pct_used")
        if isinstance(pct_used, (int, float)) and pct_used >= 80:
            add(
                "HIGH" if pct_used >= 90 else "MEDIUM",
                "storage",
                f"Volume {vol.get('mount')} is {pct_used:.1f}% full ({vol.get('free_gb')} GB free)",
                f"Used {vol.get('used_gb')} / {vol.get('size_gb')} GB",
                "Free space below ~75% to prevent SSD SLC-cache collapse and OS paging stalls.",
            )

    # 4. Windows-specific deep forensic rules
    if os_name == "windows":
        # RAM EXPO/XMP check
        for dimm in probe.get("ram_dimms", []) or []:
            part = str(dimm.get("part_number", ""))
            speed = dimm.get("configured_speed") or 0
            m = re.search(r"(?:5M\d[A-Z]|DDR5[-_]?|PC5[-_]?)?(5600|6000|6200|6400|6600|6800|7200)", part)
            if m and speed and speed < int(m.group(1)):
                add(
                    "HIGH",
                    "hardware",
                    f"RAM running below rated speed ({speed} MT/s vs {m.group(1)} MT/s kit)",
                    f"DIMM {part} configured at {speed} MT/s @ {dimm.get('voltage_mv')} mV",
                    "Enable AMD EXPO / Intel XMP in UEFI BIOS on next reboot.",
                )
                break

        # OEM BIOS guard
        board = str((probe.get("hardware") or {}).get("motherboard_product", ""))
        bios_ver = str((probe.get("hardware") or {}).get("bios_version", ""))
        if re.search(r"-Y\d|YY\d", board + " " + bios_ver, re.IGNORECASE):
            add(
                "INFO",
                "firmware",
                f"OEM motherboard/BIOS detected ({board} / {bios_ver})",
                f"System vendor: {(probe.get('hardware') or {}).get('system_manufacturer')} {(probe.get('hardware') or {}).get('system_model')}",
                "Do NOT flash retail motherboard BIOS images; check OEM support by serial number only.",
            )

        # Kernel Non-Paged Pool leak
        npp_gb = (probe.get("memory") or {}).get("pool_nonpaged_gb", 0) or 0
        if npp_gb >= 1.5:
            add(
                "CRITICAL" if npp_gb >= 3.0 else "HIGH",
                "kernel",
                f"Abnormal Non-Paged Pool kernel memory bloat ({npp_gb:.2f} GB)",
                f"Non-Paged: {npp_gb:.2f} GB | Paged: {(probe.get('memory') or {}).get('pool_paged_gb', 0)} GB | Uptime: {(probe.get('system') or {}).get('uptime_hours', 0)}h",
                "Audit third-party kernel/network filter drivers (e.g., NetLimiter nldrv.sys, RGB/QoS suites, VPN conflicts) and reboot.",
            )

        # Realtek 8851BE / 8852BE LpsEn bug
        for nic in probe.get("wifi_registry", []) or []:
            if nic.get("lps_en") not in (None, 0):
                add(
                    "HIGH",
                    "network",
                    f"Realtek Wi-Fi power-throttling flag active (LpsEn={nic.get('lps_en')})",
                    f"{nic.get('driver_desc')} (PnPCapabilities={nic.get('pnp_capabilities')})",
                    "Set LpsEn=0 and PnPCapabilities=24 in adapter class registry key (applies after reboot).",
                )

        # Wi-Fi extender / repeater check
        wifi = probe.get("wifi") or {}
        ssid = str(wifi.get("ssid", ""))
        if re.search(r"[-_ ]EXT\b", ssid, re.IGNORECASE):
            add(
                "HIGH",
                "network",
                f"Connected to a Wi-Fi range extender ({ssid})",
                f"Band={wifi.get('band')} Ch={wifi.get('channel')} Radio={wifi.get('radio_type')} Link={wifi.get('rx_mbps')} Mbps",
                "Single-radio repeaters halve throughput and cause co-channel interference; connect directly to main router/mesh or Ethernet.",
            )

        # USB 2.0 bottlenecked external drives
        usb2_disks = [d for d in (probe.get("usb_drives") or []) if d.get("on_usb2_controller")]
        if usb2_disks:
            add(
                "HIGH",
                "storage",
                f"{len(usb2_disks)} external drive(s) bottlenecked on USB 2.0 (480 Mbps shared bus)",
                ", ".join(d.get("model", "unknown") for d in usb2_disks),
                "Move external media/data drives directly onto rear motherboard USB 3.2 ports or a powered USB 3.0+ hub.",
            )

        # 60-day hardware/OS fault logs
        faults = probe.get("faults_60d") or {}
        if (faults.get("disk_bad_blocks", 0) or 0) > 0 or (faults.get("disk_io_hw_fail", 0) or 0) > 0:
            add(
                "CRITICAL",
                "storage",
                f"Hardware disk errors in last 60d: {faults.get('disk_bad_blocks', 0)} bad blocks, {faults.get('disk_io_hw_fail', 0)} I/O failures",
                f"Disk retries (153): {faults.get('disk_io_retry', 0)}",
                "Run elevated smartctl across all drives immediately and back up any drive reporting reallocated/pending sectors.",
            )
        if (faults.get("nvlddmkm_errors", 0) or 0) >= 3:
            add(
                "HIGH",
                "gpu",
                f"{faults.get('nvlddmkm_errors')} NVIDIA GPU driver/bus errors (nvlddmkm 13/153) in last 60d",
                f"GPU driver: {(probe.get('gpu') or {}).get('driver_version')}",
                "Clean-install latest WHQL NVIDIA driver and check PCIe seating/power delivery.",
            )
        if (faults.get("kernel_power_41", 0) or 0) >= 2:
            add(
                "HIGH",
                "stability",
                f"{faults.get('kernel_power_41')} unexpected hard crashes/reboots (Kernel-Power 41) in last 60d",
                "Indicates hard freezes, power drops, or unstable drivers/OC.",
                "Inspect crash correlation with driver/OS updates and verify PSU/GPU/RAM stability.",
            )
        if (faults.get("volsnap_36", 0) or 0) > 0:
            add(
                "MEDIUM",
                "os_health",
                f"Shadow Copy storage cap hit {faults.get('volsnap_36')} times (Volsnap 36)",
                "Causes System Restore (SrTasks) RAM and disk thrashing.",
                "Resize C: shadowstorage maxsize to 20GB via vssadmin.",
            )
        if (faults.get("wsearch_corrupt", 0) or 0) > 0:
            add(
                "MEDIUM",
                "os_health",
                f"Windows Search index corruption logged ({faults.get('wsearch_corrupt')} events)",
                "Causes sustained SearchIndexer RAM/disk churn.",
                "Reset WSearch SetupCompletedSuccessfully=0 and restart WSearch to rebuild cleanly.",
            )
        if (faults.get("tcpip_port_exhaustion", 0) or 0) > 0:
            add(
                "MEDIUM",
                "network",
                f"Ephemeral TCP/UDP port exhaustion logged {faults.get('tcpip_port_exhaustion')} times",
                "Tcpip Event IDs 4231 / 4266.",
                "Check for leaking socket apps/daemons and Hyper-V/WSL port exclusions.",
            )

        # Pending reboot & updates
        upd = probe.get("updates") or {}
        if upd.get("reboot_pending"):
            add(
                "HIGH",
                "updates",
                "Pending Windows reboot active (staged OS/CBS updates waiting)",
                f"Pending file renames: {upd.get('pending_file_renames', 0)} | Pending updates: {len(upd.get('pending_updates') or [])}",
                "Finish installing pending updates and reboot cleanly; do NOT wipe SoftwareDistribution\\Download first.",
            )

        # Duplicate app versions & bloat
        dups = probe.get("duplicate_suites") or []
        if dups:
            add(
                "MEDIUM",
                "bloat",
                f"{len(dups)} duplicate major app version(s) installed side-by-side",
                ", ".join(dups[:8]),
                "Ask user whether older major versions can be uninstalled to reclaim 10–30+ GB.",
            )

    # 5. macOS-specific rules
    elif os_name == "macos":
        snaps = probe.get("apfs_local_snapshots") or []
        if len(snaps) >= 3:
            add(
                "MEDIUM",
                "storage",
                f"{len(snaps)} APFS local Time Machine snapshots locking purgeable space",
                ", ".join(snaps[:5]),
                "Ask user before thinning local snapshots via tmutil thinlocalsnapshots.",
            )
        swap_mb = (probe.get("memory") or {}).get("swap_used_mb", 0) or 0
        if swap_mb >= 4096:
            add(
                "HIGH",
                "memory",
                f"Heavy macOS swap usage ({swap_mb:.0f} MB)",
                f"Memory pressure: {(probe.get('memory') or {}).get('pressure', 'unknown')}",
                "Trim heavy LaunchAgents/login items and browser/Electron tab bloat.",
            )
        orphans = probe.get("orphaned_launch_agents") or []
        if orphans:
            add(
                "MEDIUM",
                "bloat",
                f"{len(orphans)} orphaned LaunchAgent plist(s) pointing to missing binaries",
                ", ".join(orphans[:5]),
                "Bootout and archive orphaned plists into a rollback snapshot.",
            )

    # 6. Linux-specific rules
    elif os_name == "linux":
        j_mb = (probe.get("journald_mb") or 0)
        if j_mb >= 500:
            add(
                "MEDIUM",
                "storage",
                f"systemd journal consuming {j_mb:.0f} MB",
                "Uncapped /var/log/journal grows indefinitely.",
                "Vacuum safely with journalctl --vacuum-size=200M.",
            )
        failed = probe.get("failed_units") or []
        if failed:
            add(
                "HIGH",
                "os_health",
                f"{len(failed)} failed systemd unit(s)",
                ", ".join(failed[:8]),
                "Inspect failed units via systemctl status before disabling or fixing.",
            )
        sunrec_mb = (probe.get("memory") or {}).get("slab_unreclaim_mb", 0) or 0
        if sunrec_mb >= 2048:
            add(
                "HIGH",
                "kernel",
                f"High unreclaimable kernel slab memory ({sunrec_mb:.0f} MB)",
                "Inspect /proc/slabinfo for leaking kernel caches or drivers.",
                "Check dmesg and third-party kernel modules.",
            )
        dmesg_err = probe.get("dmesg_hw_errors") or []
        if dmesg_err:
            add(
                "CRITICAL",
                "hardware",
                f"{len(dmesg_err)} hardware/storage/GPU kernel error(s) in dmesg",
                " | ".join(dmesg_err[:3]),
                "Inspect SMART health and GPU/PCIe logs immediately.",
            )

    # 7. Cross-OS startup weight
    startups = probe.get("startup_items") or []
    if len(startups) >= 12:
        add(
            "MEDIUM",
            "bloat",
            f"{len(startups)} auto-start login items configured",
            ", ".join(str(s.get("name", s)) for s in startups[:10]),
            "Interview user and disable non-essential auto-starts (backed up to snapshot).",
        )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 9))
    return findings


# ---------------------------------------------------------------------------
# Commands: scan, folders, plan, apply, undo, weigh-in
# ---------------------------------------------------------------------------

def cmd_scan(args: argparse.Namespace) -> int:
    os_name = host_os()
    SCANS_DIR.mkdir(parents=True, exist_ok=True)

    probe = run_native_probe(os_name)
    path_audit = audit_path_env()

    caches = []
    for t in known_cache_targets(os_name):
        p = Path(t["path"])
        st = dir_stats(p, max_files=80_000, timeout_sec=5.0)
        if st["exists"] and st["bytes"] > 0:
            caches.append({
                "label": t["label"],
                "path": str(p),
                "bytes": st["bytes"],
                "size_human": human_bytes(st["bytes"]),
                "files": st["files"],
                "age_days": st["age_days"],
                "risk": t["risk"],
                "mode": t["mode"],
                "min_age_days": t.get("min_age_days", 0),
                "requires_admin": t["requires_admin"],
                "note": t["note"],
            })
    caches.sort(key=lambda c: c["bytes"], reverse=True)

    heavy_folders = scan_heavy_folders(Path.home(), min_mb=args.min_mb, top_n=args.top, max_depth=args.depth)

    scan_data: Dict[str, Any] = {
        "schema": "glp.scan.v1",
        "version": VERSION,
        "timestamp": utc_now_iso(),
        "os": os_name,
        "platform": platform.platform(),
        "hostname": platform.node(),
        "is_elevated": is_elevated(),
        "probe": probe,
        "path_audit": path_audit,
        "caches": caches,
        "heavy_home_folders": heavy_folders,
    }
    scan_data["findings"] = analyze_findings(scan_data)

    out_path = Path(args.out).expanduser() if args.out else (SCANS_DIR / f"scan_{timestamp_slug()}.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(scan_data, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps({"scan_file": str(out_path), **scan_data}, indent=2))
    else:
        print(f"GLP.exe v{VERSION} Weigh-In Scan ({os_name} | elevated={scan_data['is_elevated']})")
        print(f"Saved: {out_path}\n")
        print(f"=== TOP FINDINGS ({len(scan_data['findings'])}) ===")
        for f in scan_data["findings"]:
            print(f"  [{f['severity']}] ({f['category']}) {f['title']}")
            print(f"      Evidence: {f['evidence']}")
            print(f"      Action:   {f['recommendation']}")
        print(f"\n=== DETECTED CACHES & TEMP ({len(caches)}) ===")
        for c in caches[:15]:
            adm = " [ADMIN]" if c["requires_admin"] else ""
            print(f"  [{c['risk']}{adm}] {c['size_human']:>9}  {c['label']} -> {c['path']}")
        print(f"\n=== HEAVY HOME FOLDERS (>= {args.min_mb} MB) — ASK BEFORE TOUCHING ===")
        for h in heavy_folders[:15]:
            print(f"  [{h['risk']}] {h['size_human']:>9}  age={h['age_days']}d  {h['path']}")
    return 0


def cmd_folders(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser().resolve()
    items = scan_heavy_folders(root, min_mb=args.min_mb, top_n=args.top, max_depth=args.depth)
    if args.json:
        print(json.dumps({"root": str(root), "min_mb": args.min_mb, "folders": items}, indent=2))
    else:
        print(f"Folder Weigh-In: {root} (>= {args.min_mb} MB)")
        if not items:
            print("  No directories exceeded threshold.")
        for h in items:
            trunc = "+" if h["truncated"] else ""
            print(f"  [{h['risk']:6}] {h['size_human']:>9}{trunc} | {h['files']:>7} files | newest={h['newest_mtime']} | {h['path']}")
    return 0


def build_plan_from_scan(scan_data: Dict[str, Any], approve_safe: bool = False) -> Dict[str, Any]:
    actions: List[Dict[str, Any]] = []
    idx = 1

    def next_id(prefix: str) -> str:
        nonlocal idx
        aid = f"{prefix}_{idx:03d}"
        idx += 1
        return aid

    # Cache / temp actions
    for c in scan_data.get("caches", []) or []:
        if c["mode"] == "inspect_only" or c["bytes"] < 5 * 1024 * 1024:
            continue
        is_safe = c["risk"] == "SAFE"
        actions.append({
            "id": next_id("cache"),
            "kind": "clean_stale_dir" if c["mode"] == "clean_stale" else "clean_dir_contents",
            "label": c["label"],
            "path": c["path"],
            "min_age_days": c.get("min_age_days", 0),
            "risk": c["risk"],
            "requires_admin": bool(c.get("requires_admin", False)),
            "reversible": False,
            "estimated_mb": round(c["bytes"] / (1024 * 1024), 1),
            "note": c["note"],
            "approved": bool(approve_safe and is_safe),
        })

    # Heavy folders (ALWAYS approved=False so agent MUST interview user!)
    for h in (scan_data.get("heavy_home_folders") or [])[:15]:
        if h.get("protected"):
            continue
        actions.append({
            "id": next_id("folder"),
            "kind": "quarantine_dir",
            "label": f"Folder: {Path(h['path']).name}",
            "path": h["path"],
            "risk": h["risk"],
            "requires_admin": False,
            "reversible": True,
            "estimated_mb": round(h["bytes"] / (1024 * 1024), 1),
            "note": f"Category={h['category']}, age={h['age_days']}d — MUST ask user before approving.",
            "approved": False,
        })

    # Dead/duplicate PATH cleanup (Windows user PATH supported natively; POSIX reported)
    pa = scan_data.get("path_audit") or {}
    if (pa.get("dead_entries") or pa.get("duplicate_entries")) and scan_data.get("os") == "windows":
        actions.append({
            "id": next_id("path"),
            "kind": "clean_user_path",
            "label": f"Prune {len(pa.get('dead_entries', []))} dead / {len(pa.get('duplicate_entries', []))} dup user PATH entries",
            "risk": "SAFE",
            "requires_admin": False,
            "reversible": True,
            "estimated_mb": 0.0,
            "note": "Backs up HKCU\\Environment\\Path before removing non-existent or duplicate entries.",
            "approved": bool(approve_safe),
        })

    # Windows Realtek LpsEn fix if detected
    probe = scan_data.get("probe") or {}
    if scan_data.get("os") == "windows":
        for nic in probe.get("wifi_registry") or []:
            if nic.get("lps_en") not in (None, 0) and nic.get("reg_path"):
                actions.append({
                    "id": next_id("wifi"),
                    "kind": "set_registry_dword",
                    "label": f"Disable Realtek Wi-Fi throttling (LpsEn=0) on {nic.get('driver_desc')}",
                    "reg_path": nic["reg_path"],
                    "values": {"LpsEn": 0, "PnPCapabilities": 24},
                    "risk": "REVIEW",
                    "requires_admin": True,
                    "reversible": True,
                    "estimated_mb": 0.0,
                    "note": "Fixes known Realtek 8851BE/8852BE Windows 11 download collapse (applies after reboot).",
                    "approved": False,
                })

    return {
        "schema": "glp.plan.v1",
        "created_at": utc_now_iso(),
        "os": scan_data.get("os"),
        "source_scan": scan_data.get("timestamp"),
        "actions": actions,
    }


def cmd_plan(args: argparse.Namespace) -> int:
    scan_path = Path(args.scan).expanduser()
    scan_data = json.loads(scan_path.read_text(encoding="utf-8"))
    plan = build_plan_from_scan(scan_data, approve_safe=args.approve_safe)

    PLANS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = Path(args.out).expanduser() if args.out else (PLANS_DIR / f"plan_{timestamp_slug()}.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(plan, indent=2), encoding="utf-8")

    approved_cnt = sum(1 for a in plan["actions"] if a["approved"])
    print(f"Plan written: {out_path}")
    print(f"Actions: {len(plan['actions'])} total | {approved_cnt} pre-approved | {len(plan['actions']) - approved_cnt} awaiting user confirmation")
    return 0


def _delete_stale_inside(root: Path, min_age_days: float) -> Tuple[int, int]:
    """Delete files/subdirs directly inside root older than min_age_days. Returns (count, bytes_freed)."""
    cutoff = time.time() - (min_age_days * 86400.0)
    removed = 0
    freed = 0
    if not root.exists() or not root.is_dir():
        return 0, 0
    for item in list(root.iterdir()):
        try:
            st = item.lstat()
            if min_age_days > 0 and st.st_mtime >= cutoff:
                continue
            item_bytes = dir_stats(item, max_files=50_000, timeout_sec=3.0)["bytes"] if item.is_dir() and not item.is_symlink() else st.st_size
            if item.is_dir() and not item.is_symlink():
                shutil.rmtree(item)
            else:
                item.unlink()
            removed += 1
            freed += item_bytes
        except OSError:
            continue
    return removed, freed


def _apply_clean_user_path_windows(snapshot_entries: List[Dict[str, Any]]) -> str:
    import winreg  # type: ignore

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        try:
            orig_val, reg_type = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            return "HKCU\\Environment\\Path not set; skipped."

        parts = [p for p in orig_val.split(";") if p.strip()]
        seen = set()
        kept = []
        removed = []
        for p in parts:
            expanded = os.path.expandvars(p.strip().strip('"'))
            norm = os.path.normpath(expanded).lower()
            if norm in seen or not Path(expanded).exists():
                removed.append(p)
            else:
                seen.add(norm)
                kept.append(p)

        if not removed:
            return "User PATH already clean (0 dead/duplicate entries)."

        snapshot_entries.append({
            "kind": "restore_reg_value",
            "hive": "HKCU",
            "subkey": "Environment",
            "name": "Path",
            "old_value": orig_val,
            "reg_type": reg_type,
        })
        new_val = ";".join(kept)
        winreg.SetValueEx(key, "Path", 0, reg_type, new_val)
        return f"Removed {len(removed)} dead/duplicate user PATH entries."


def _apply_set_registry_dword_windows(action: Dict[str, Any], snapshot_entries: List[Dict[str, Any]]) -> str:
    import winreg  # type: ignore

    reg_path = action["reg_path"]
    # Strip HKLM:\ or HKEY_LOCAL_MACHINE\
    m = re.match(r"^(HKLM|HKEY_LOCAL_MACHINE|HKCU|HKEY_CURRENT_USER):?\\(.+)$", reg_path, re.IGNORECASE)
    if not m:
        raise ValueError(f"Unsupported registry path format: {reg_path}")
    hive_str = "HKLM" if m.group(1).upper().startswith("HKLM") or "LOCAL_MACHINE" in m.group(1).upper() else "HKCU"
    hive = winreg.HKEY_LOCAL_MACHINE if hive_str == "HKLM" else winreg.HKEY_CURRENT_USER
    subkey = m.group(2)

    changed = []
    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        for name, new_val in (action.get("values") or {}).items():
            try:
                old_val, old_type = winreg.QueryValueEx(key, name)
                existed = True
            except FileNotFoundError:
                old_val, old_type, existed = None, winreg.REG_DWORD, False
            snapshot_entries.append({
                "kind": "restore_reg_value",
                "hive": hive_str,
                "subkey": subkey,
                "name": name,
                "existed": existed,
                "old_value": old_val,
                "reg_type": old_type,
            })
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(new_val))
            changed.append(f"{name}={new_val}")
    return f"Updated {reg_path}: {', '.join(changed)}"


def apply_plan(plan: Dict[str, Any], execute: bool = False, only_user: bool = False, only_admin: bool = False, snapshot_root: Optional[Path] = None) -> Dict[str, Any]:
    """Execute (or dry-run) an approved plan and write a rollback snapshot manifest."""
    elevated = is_elevated()
    snap_id = f"snap_{timestamp_slug()}"
    snap_dir = (snapshot_root or SNAPSHOTS_DIR) / snap_id
    quarantine_dir = snap_dir / "quarantine"
    rollback_entries: List[Dict[str, Any]] = []
    report: List[Dict[str, Any]] = []
    deferred_admin: List[str] = []
    total_freed_bytes = 0

    for action in plan.get("actions", []):
        aid = action.get("id", "unknown")
        if not action.get("approved", False):
            report.append({"id": aid, "status": "skipped_unapproved", "label": action.get("label")})
            continue
        req_admin = bool(action.get("requires_admin", False))
        if only_user and req_admin:
            report.append({"id": aid, "status": "skipped_admin_filter", "label": action.get("label")})
            continue
        if only_admin and not req_admin:
            report.append({"id": aid, "status": "skipped_user_filter", "label": action.get("label")})
            continue
        if req_admin and not elevated:
            deferred_admin.append(aid)
            report.append({"id": aid, "status": "needs_elevation", "label": action.get("label")})
            continue

        kind = action.get("kind")
        if "path" in action:
            target = Path(action["path"]).expanduser()
            if is_protected_path(target):
                report.append({"id": aid, "status": "blocked_protected_path", "path": str(target)})
                continue

        if not execute:
            report.append({"id": aid, "status": "dry_run_ok", "kind": kind, "label": action.get("label")})
            continue

        try:
            if kind in ("clean_stale_dir", "clean_dir_contents"):
                min_age = float(action.get("min_age_days", 0)) if kind == "clean_stale_dir" else 0.0
                cnt, freed = _delete_stale_inside(Path(action["path"]).expanduser(), min_age)
                total_freed_bytes += freed
                report.append({"id": aid, "status": "done", "items_removed": cnt, "freed_human": human_bytes(freed), "label": action.get("label")})

            elif kind == "quarantine_dir":
                src = Path(action["path"]).expanduser().resolve()
                if not src.exists():
                    report.append({"id": aid, "status": "not_found", "path": str(src)})
                    continue
                sz = dir_stats(src, max_files=100_000, timeout_sec=5.0)["bytes"]
                quarantine_dir.mkdir(parents=True, exist_ok=True)
                dst = quarantine_dir / f"{aid}_{src.name}"
                shutil.move(str(src), str(dst))
                rollback_entries.append({"kind": "restore_moved_path", "src": str(src), "backup": str(dst)})
                total_freed_bytes += sz
                report.append({"id": aid, "status": "quarantined", "backup": str(dst), "freed_human": human_bytes(sz)})

            elif kind == "delete_dir":
                src = Path(action["path"]).expanduser().resolve()
                if not src.exists():
                    report.append({"id": aid, "status": "not_found", "path": str(src)})
                    continue
                sz = dir_stats(src, max_files=100_000, timeout_sec=5.0)["bytes"]
                shutil.rmtree(src)
                total_freed_bytes += sz
                report.append({"id": aid, "status": "deleted", "freed_human": human_bytes(sz)})

            elif kind == "clean_user_path" and host_os() == "windows":
                msg = _apply_clean_user_path_windows(rollback_entries)
                report.append({"id": aid, "status": "done", "detail": msg})

            elif kind == "set_registry_dword" and host_os() == "windows":
                msg = _apply_set_registry_dword_windows(action, rollback_entries)
                report.append({"id": aid, "status": "done", "detail": msg})

            elif kind == "move_file_backup":
                src = Path(action["path"]).expanduser().resolve()
                if not src.exists():
                    report.append({"id": aid, "status": "not_found", "path": str(src)})
                    continue
                quarantine_dir.mkdir(parents=True, exist_ok=True)
                dst = quarantine_dir / f"{aid}_{src.name}"
                shutil.move(str(src), str(dst))
                rollback_entries.append({"kind": "restore_moved_path", "src": str(src), "backup": str(dst)})
                report.append({"id": aid, "status": "backed_up_and_moved", "backup": str(dst)})

            else:
                report.append({"id": aid, "status": "unsupported_kind", "kind": kind})

        except Exception as exc:
            report.append({"id": aid, "status": "error", "error": str(exc)})

    manifest_path = None
    if execute and rollback_entries:
        snap_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "schema": "glp.snapshot.v1",
            "snapshot_id": snap_id,
            "created_at": utc_now_iso(),
            "os": host_os(),
            "entries": rollback_entries,
        }
        manifest_path = snap_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "mode": "execute" if execute else "dry_run",
        "elevated": elevated,
        "snapshot_id": snap_id if manifest_path else None,
        "manifest_path": str(manifest_path) if manifest_path else None,
        "total_freed_bytes": total_freed_bytes,
        "total_freed_human": human_bytes(total_freed_bytes),
        "deferred_admin_ids": deferred_admin,
        "results": report,
    }


def cmd_apply(args: argparse.Namespace) -> int:
    plan_path = Path(args.plan).expanduser()
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    res = apply_plan(plan, execute=args.execute, only_user=args.only_user, only_admin=args.only_admin)
    print(json.dumps(res, indent=2))
    if res["deferred_admin_ids"]:
        print(
            f"\n[ADMIN NEEDED] {len(res['deferred_admin_ids'])} approved action(s) require elevation. "
            f"Run once in an Admin/sudo shell:\n  python scripts/glp.py apply --plan \"{plan_path}\" --execute --only-admin",
            file=sys.stderr,
        )
    return 0


def undo_snapshot(snapshot_id: str, execute: bool = False, snapshot_root: Optional[Path] = None) -> Dict[str, Any]:
    snap_dir = (snapshot_root or SNAPSHOTS_DIR) / snapshot_id
    manifest_path = snap_dir / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Snapshot manifest not found: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    results = []
    for entry in reversed(manifest.get("entries", [])):
        kind = entry.get("kind")
        if not execute:
            results.append({"kind": kind, "status": "dry_run_ok", "entry": entry})
            continue
        if kind == "restore_moved_path":
            src = Path(entry["src"])
            bak = Path(entry["backup"])
            if bak.exists():
                src.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(bak), str(src))
                results.append({"kind": kind, "status": "restored", "path": str(src)})
            else:
                results.append({"kind": kind, "status": "backup_missing", "backup": str(bak)})
        elif kind == "restore_reg_value" and host_os() == "windows":
            import winreg  # type: ignore

            hive = winreg.HKEY_LOCAL_MACHINE if entry["hive"] == "HKLM" else winreg.HKEY_CURRENT_USER
            with winreg.OpenKey(hive, entry["subkey"], 0, winreg.KEY_WRITE) as key:
                if entry.get("existed", True):
                    winreg.SetValueEx(key, entry["name"], 0, int(entry["reg_type"]), entry["old_value"])
                    results.append({"kind": kind, "status": "restored", "name": entry["name"]})
                else:
                    try:
                        winreg.DeleteValue(key, entry["name"])
                    except FileNotFoundError:
                        pass
                    results.append({"kind": kind, "status": "deleted_added_value", "name": entry["name"]})
        else:
            results.append({"kind": kind, "status": "unsupported"})

    return {"snapshot_id": snapshot_id, "mode": "execute" if execute else "dry_run", "results": results}


def cmd_undo(args: argparse.Namespace) -> int:
    res = undo_snapshot(args.snapshot_id, execute=args.execute)
    print(json.dumps(res, indent=2))
    return 0


def compute_weigh_in(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    b_vols = {v.get("mount"): v for v in ((before.get("probe") or {}).get("volumes") or [])}
    a_vols = {v.get("mount"): v for v in ((after.get("probe") or {}).get("volumes") or [])}
    vol_deltas = []
    for mount, bv in b_vols.items():
        if mount in a_vols:
            av = a_vols[mount]
            freed_gb = round((av.get("free_gb", 0) or 0) - (bv.get("free_gb", 0) or 0), 2)
            vol_deltas.append({
                "mount": mount,
                "before_used_pct": bv.get("pct_used"),
                "after_used_pct": av.get("pct_used"),
                "freed_gb": freed_gb,
            })

    b_start = len(((before.get("probe") or {}).get("startup_items") or []))
    a_start = len(((after.get("probe") or {}).get("startup_items") or []))
    b_dead = len((before.get("path_audit") or {}).get("dead_entries", []))
    a_dead = len((after.get("path_audit") or {}).get("dead_entries", []))
    b_titles = {f["title"] for f in (before.get("findings") or [])}
    a_titles = {f["title"] for f in (after.get("findings") or [])}

    return {
        "before_timestamp": before.get("timestamp"),
        "after_timestamp": after.get("timestamp"),
        "volumes": vol_deltas,
        "startup_items": {"before": b_start, "after": a_start, "delta": a_start - b_start},
        "dead_path_entries": {"before": b_dead, "after": a_dead, "delta": a_dead - b_dead},
        "findings_resolved": sorted(b_titles - a_titles),
        "findings_remaining": sorted(a_titles),
    }


def cmd_weigh_in(args: argparse.Namespace) -> int:
    before = json.loads(Path(args.before).expanduser().read_text(encoding="utf-8"))
    after = json.loads(Path(args.after).expanduser().read_text(encoding="utf-8"))
    delta = compute_weigh_in(before, after)
    print(json.dumps(delta, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="glp.py", description="GLP.exe — Cross-OS Forensic System Lean-Out Engine")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Run read-only forensic weigh-in scan")
    p_scan.add_argument("--out", help="Output JSON file path")
    p_scan.add_argument("--min-mb", type=int, default=500, help="Minimum MB for heavy home folders (default: 500)")
    p_scan.add_argument("--top", type=int, default=25, help="Max heavy folders to report (default: 25)")
    p_scan.add_argument("--depth", type=int, default=2, help="Folder scan depth (default: 2)")
    p_scan.add_argument("--json", action="store_true", help="Emit full JSON to stdout")
    p_scan.set_defaults(func=cmd_scan)

    p_fld = sub.add_parser("folders", help="Drill into heavy folders under any root for user triage")
    p_fld.add_argument("--root", default=str(Path.home()), help="Directory root to scan")
    p_fld.add_argument("--min-mb", type=int, default=250, help="Minimum MB threshold (default: 250)")
    p_fld.add_argument("--top", type=int, default=30, help="Max folders to return")
    p_fld.add_argument("--depth", type=int, default=2, help="Scan depth")
    p_fld.add_argument("--json", action="store_true", help="Emit JSON to stdout")
    p_fld.set_defaults(func=cmd_folders)

    p_plan = sub.add_parser("plan", help="Build an auditable action plan JSON from a scan")
    p_plan.add_argument("--scan", required=True, help="Path to scan JSON")
    p_plan.add_argument("--out", help="Output plan JSON path")
    p_plan.add_argument("--approve-safe", action="store_true", help="Pre-approve SAFE ephemeral cleanup items only")
    p_plan.set_defaults(func=cmd_plan)

    p_app = sub.add_parser("apply", help="Apply an approved plan JSON (dry-run by default)")
    p_app.add_argument("--plan", required=True, help="Path to plan JSON")
    p_app.add_argument("--execute", action="store_true", help="Actually apply changes (omit for dry-run)")
    p_app.add_argument("--only-user", action="store_true", help="Run only non-admin actions")
    p_app.add_argument("--only-admin", action="store_true", help="Run only admin actions")
    p_app.set_defaults(func=cmd_apply)

    p_undo = sub.add_parser("undo", help="Reverse a rollback snapshot")
    p_undo.add_argument("snapshot_id", help="Snapshot ID (e.g. snap_20261210_165500)")
    p_undo.add_argument("--execute", action="store_true", help="Actually restore snapshot (omit for dry-run)")
    p_undo.set_defaults(func=cmd_undo)

    p_wi = sub.add_parser("weigh-in", help="Compare before/after scan JSONs")
    p_wi.add_argument("--before", required=True, help="Baseline scan JSON")
    p_wi.add_argument("--after", required=True, help="Post-cleanup scan JSON")
    p_wi.set_defaults(func=cmd_weigh_in)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

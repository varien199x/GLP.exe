# GLP.exe

**Deep forensic system lean-out for any AI agent on Windows, macOS, and Linux.**

Computers don't get slow from one thing—they accumulate stacked weight across hardware misconfigurations, firmware drift, kernel pool leaks, USB/Wi-Fi bottlenecks, corrupt OS indexes, dead `PATH` entries, duplicate software generations, and forgotten caches.

**GLP.exe** gives any coding agent (**Claude Code, Antigravity, Codex, Cursor, OpenCode, Gemini CLI**) one shared forensic thesis and a **zero-dependency Python + native OS probe engine** to audit your machine deeply, **interview you before deleting any meaningful folder or app**, apply changes with **automatic rollback snapshots**, and verify the before-and-after weigh-in.

---

## Install into Any Agent

### Universal Agent Skills CLI (Antigravity, Claude Code, Codex, Cursor, OpenCode)
```bash
npx skills add varien199x/GLP.exe
```

### Or Clone Directly
```bash
git clone https://github.com/varien199x/GLP.exe.git
cd GLP.exe
```

This repo includes native entry points so any agent picks up the exact same protocol automatically:
- [`SKILL.md`](SKILL.md) — Open Agent Skills specification
- [`AGENTS.md`](AGENTS.md) — Codex / OpenCode / universal agent root doc
- [`CLAUDE.md`](CLAUDE.md) — Claude Code root doc
- [`.cursor/rules/glp.mdc`](.cursor/rules/glp.mdc) — Cursor rule

Once installed, just tell your agent:
> *"Run GLP on this machine—audit everything (hardware, drivers, firmware, storage, network, startup bloat, folders) and help me lean it out."*

---

## How It Works (4-Phase Forensic Protocol)

1. **Read-Only Weigh-In (`scan`)**
   Runs a zero-dependency native OS probe (`win_probe.ps1`, `mac_probe.sh`, or `linux_probe.sh`) plus a Python filesystem, cache, and `PATH` audit. Saves a baseline snapshot to `~/.glp/scans/` and ranks concrete findings (`CRITICAL`, `HIGH`, `MEDIUM`, `INFO`).
2. **Interactive Triage & Folder Interview (Mandatory Gate)**
   Groups findings into `SAFE` (stale temp, crash dumps, dead `PATH`), `REVIEW` (build/dev caches, duplicate app generations, background updaters), and `ASK` (user folders, ML model caches, backups). The agent **never silently deletes folders or apps**—it shows exact sizes, ages, and impact and asks you first.
3. **Transactional Execution with Rollback (`plan` → `apply`)**
   Only items explicitly marked `"approved": true` run. Every reversible change (registry edits, startup entries, quarantined folders, `PATH` edits) writes a snapshot manifest to `~/.glp/snapshots/<id>/manifest.json`. Undo anything anytime with `glp.py undo <snapshot_id> --execute`.
4. **Before / After Weigh-In (`weigh-in`)**
   Re-scans and prints verified deltas: GB freed per volume, startup count cut, dead `PATH` entries removed, findings resolved, and any remaining physical/BIOS actions.

---

## What GLP.exe Inspects Across Platforms

| Layer | Windows | macOS | Linux |
|---|---|---|---|
| **Hardware & Firmware** | OEM vs. retail BIOS brick guard, RAM EXPO/XMP speed vs. DIMM spec, GPU/PCIe link (`nvidia-smi`), power plan | Chip/model, `softwareupdate`, NVMe SMART, thermal throttling (`pmset`) | DMI BIOS, `fwupdmgr` (LVFS), CPU governor, kernel/hardware `dmesg` errors |
| **Storage & USB** | USB 2.0 hub/controller bottlenecks on external drives, UASP vs. `USBSTOR`, QLC/pagefile pressure, 60d `disk 7/153/154` faults | APFS local Time Machine snapshots, Xcode `DerivedData` / `CoreSimulator`, `Docker.raw`, `MobileSync` backups | Mount fullness, `journald` bloat, `/var/cache` packages, Snap/Flatpak/Docker weight, `smartctl`/NVMe |
| **Kernel & Network** | Non-Paged/Paged Pool leaks (e.g., `nldrv.sys`/filter drivers), Realtek `LpsEn` throttling, `-EXT` Wi-Fi repeater detection, `Tcpip 4231/4266` port exhaustion | Swap pressure, `SystemExtensions`/VPN conflicts, Wi-Fi link & DNS, runaway Spotlight (`mds_stores`) | `SUnreclaim` kernel slab bloat, `systemctl --failed`, NIC errors/drops, DNS |
| **OS Health & Bloat** | Corrupt `WSearch` (`7042/3602`), `Volsnap 36` shadow-copy caps, pending CBS/WU reboots, duplicate suites (e.g., Adobe 2026+2027), dead `PATH` | Orphaned `LaunchAgents` pointing to missing binaries, `brew outdated`, crash reports, dead `PATH` | Failed systemd units, XDG autostart + user systemd units, coredumps, dead `PATH` |

---

## Zero-Dependency CLI Reference

Requires only **Python 3.9+** (standard library only—zero `pip install`).

```bash
# 1. Read-only baseline weigh-in
python3 scripts/glp.py scan

# 2. Drill into any heavy drive or directory before asking the user
python3 scripts/glp.py folders --root ~/Downloads --min-mb 250

# 3. Generate an auditable action plan (all REVIEW/ASK items default to approved=false)
python3 scripts/glp.py plan --scan ~/.glp/scans/scan_<ts>.json --out ~/.glp/plans/plan.json

# 4. Dry-run first, then apply approved actions (auto-creates rollback snapshot)
python3 scripts/glp.py apply --plan ~/.glp/plans/plan.json
python3 scripts/glp.py apply --plan ~/.glp/plans/plan.json --execute

# 5. Undo any snapshot
python3 scripts/glp.py undo snap_<ts> --execute

# 6. Compare before vs. after weigh-in
python3 scripts/glp.py weigh-in --before <before.json> --after <after.json>
```

*(On Windows, use `python` instead of `python3`.)*

---

## Safety Model

See [`references/safety-rules.md`](references/safety-rules.md) for the full contract:
- **Hard protected-path blocklist:** Refuses to delete filesystem roots, OS system directories, or your home directory root.
- **Dry-run by default:** `apply` and `undo` never mutate anything without `--execute`.
- **Approval gate:** Every action defaults to `"approved": false`; unapproved items are skipped.
- **No silent privilege bypass:** Runs user-space actions directly and cleanly separates admin-only actions (`--only-user` / `--only-admin`) when an agent shell is non-elevated.
- **OEM BIOS & active network protection:** Never flashes retail BIOS onto OEM boards and never drops the active Wi-Fi session mid-run.

## License

MIT

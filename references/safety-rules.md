# GLP.exe Safety Rules (Non-Negotiable)

Every agent running GLP.exe MUST enforce these guardrails on Windows, macOS, and Linux.

## 1. Measure Before Cutting
- Never delete files, stop services, or modify system configuration before running a read-only baseline scan (`glp.py scan`).
- Distinguish measured facts from hypotheses. Never claim a speedup, disk failure, or memory leak without tool output proving it.

## 2. Folder & App Interview Gate
- **NEVER delete a user directory, downloads folder, project tree, media library, or installed application without explicit user confirmation.**
- Only `SAFE` ephemeral junk (temp files >24h old, crash dumps, WER/DiagnosticReports, stale installer caches) may be batched into a single confirmation.
- For every `REVIEW` or `ASK` folder/app, always show:
  - Full path / app name
  - Exact size (`GB` / `MB`) and last-modified timestamp
  - What breaks (if anything) when removed
- Hard protected roots are **never deletable** by `glp.py`: filesystem roots (`/`, `C:\`), OS directories (`/System`, `/usr`, `/bin`, `/sbin`, `/etc`, `/lib`, `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`), and the user's home root itself (`~`).

## 3. Rollback-First Execution
- Every reversible mutation (registry edit, startup entry removal, LaunchAgent/LaunchDaemon disable, systemd unit disable, `PATH` cleanup, shortcut move) MUST write a snapshot entry to `~/.glp/snapshots/<id>/manifest.json` before modifying the system.
- Prefer moving startup shortcuts/plists to snapshot backup over hard-deleting them.
- Always test with `--dry-run` before `--execute`.

## 4. Network, Connectivity & Session Preservation
- **Never disconnect, reset, or delete the currently active Wi-Fi profile or primary network interface** mid-session—doing so can sever the user's active calls or the agent's own connection.
- Only delete *unused* stale profiles during a live session; schedule adapter resets or driver restarts for reboot.
- Never upgrade or restart the agent runtime hosting the current session mid-run.

## 5. Firmware & BIOS Brick Prevention
- **Never force a retail motherboard BIOS onto an OEM prebuilt board** (e.g., Gigabyte `-Y1` / `YY1`, Acer/Dell/HP/Lenovo/CyberPowerPC OEM SKUs). Always look up firmware using the OEM's model and serial number first.
- Never run an automated BIOS flash unattended; verify whether a newer official OEM release actually exists first.
- Always verify digital signatures (`Get-AuthenticodeSignature` on Windows, `codesign`/`pkgutil` on macOS, GPG/SHA256 on Linux) before installing downloaded vendor binaries.

## 6. OS Update & Recovery Safety
- **Do not wipe `C:\Windows\SoftwareDistribution\Download`**, `/Library/Updates`, or `/var/cache/apt` while a major OS upgrade or pending security update is staged and waiting for reboot.
- Never reboot the machine automatically without explicit user approval.
- Respect explicit user hardware/system preferences (e.g., keeping a chosen Power Plan, UPS daemon, audio interface driver, media server, or local AI stack untouched).

## 7. Sanctioned Privilege Boundaries Only
- Never bypass UAC, `sudo`, SIP, Gatekeeper, SELinux, AppArmor, or sandbox boundaries.
- If elevated rights are required and unavailable in the current shell, execute all user-space actions directly and hand the user a single clean `glp.py apply --plan <plan.json> --execute --only-admin` command.

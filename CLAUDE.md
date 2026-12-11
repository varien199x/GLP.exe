# CLAUDE.md — GLP.exe

This repository is the **GLP.exe** forensic system debloat & optimization skill for **Windows, macOS, and Linux**.

Before scanning or modifying the host system:
1. Read [`SKILL.md`](SKILL.md) and [`references/safety-rules.md`](references/safety-rules.md).
2. Load the matching OS playbook in `references/` (`windows-forensics.md`, `macos-forensics.md`, or `linux-forensics.md`).
3. Always start read-only with `python3 scripts/glp.py scan` (or `python scripts/glp.py scan` on Windows).
4. Always interview the user before deleting any `REVIEW`/`ASK` folder, duplicate app suite, or user-owned data, and execute changes through `scripts/glp.py apply` so every change has a rollback snapshot in `~/.glp/snapshots/`.

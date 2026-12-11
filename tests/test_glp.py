"""Unit tests for GLP.exe forensic engine, safety guards, rollback, and cross-OS rules."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import glp  # noqa: E402


class TestGLPSafetyAndClassification(unittest.TestCase):
    def test_protected_paths_blocked(self):
        self.assertTrue(glp.is_protected_path(Path.home()))
        self.assertTrue(glp.is_protected_path(Path("/")))
        if glp.host_os() == "windows":
            self.assertTrue(glp.is_protected_path(Path("C:\\")))
            self.assertTrue(glp.is_protected_path(Path("C:\\Windows")))
            self.assertTrue(glp.is_protected_path(Path("C:\\Windows\\System32")))
            self.assertTrue(glp.is_protected_path(Path("C:\\Program Files")))

    def test_folder_classification(self):
        self.assertEqual(glp.classify_folder(Path("/tmp/CrashDumps")), ("SAFE", "ephemeral_cache"))
        self.assertEqual(glp.classify_folder(Path("/work/app/node_modules")), ("REVIEW", "build_artifact"))
        self.assertEqual(glp.classify_folder(Path("/home/user/.cache/huggingface")), ("ASK", "ml_models"))
        self.assertEqual(glp.classify_folder(Path("/home/user/Downloads")), ("ASK", "user_data"))


class TestCrossOSAnalyzer(unittest.TestCase):
    def test_windows_forensic_findings(self):
        scan = {
            "os": "windows",
            "path_audit": {"dead_entries": ["C:\\old1", "C:\\old2", "C:\\old3"], "duplicate_entries": ["C:\\dup"]},
            "caches": [{"label": "User Temp", "bytes": 6 * 1024**3, "size_human": "6.0 GB", "risk": "SAFE"}],
            "probe": {
                "system": {"uptime_hours": 280},
                "hardware": {"motherboard_product": "B650 UD AX-Y1", "bios_version": "F35 YY1", "system_manufacturer": "Acer", "system_model": "N80-181"},
                "ram_dimms": [{"part_number": "CMH64GX5M2B6000C30", "configured_speed": 4800, "voltage_mv": 1100}],
                "memory": {"pool_nonpaged_gb": 4.2, "pool_paged_gb": 4.0},
                "volumes": [{"mount": "C:\\", "used_gb": 1700, "size_gb": 1860, "free_gb": 160, "pct_used": 91.4}],
                "wifi": {"ssid": "homewifi-5G-EXT", "band": "5 GHz", "channel": "36", "radio_type": "802.11ac", "rx_mbps": "433"},
                "wifi_registry": [{"driver_desc": "Realtek 8851BE", "lps_en": 2, "pnp_capabilities": 16, "reg_path": "HKLM:\\SYSTEM\\Test"}],
                "usb_drives": [{"model": "Seagate BUP Slim", "on_usb2_controller": True}],
                "faults_60d": {"disk_bad_blocks": 43, "disk_io_hw_fail": 482, "disk_io_retry": 44, "nvlddmkm_errors": 20, "kernel_power_41": 8, "volsnap_36": 5, "wsearch_corrupt": 2, "tcpip_port_exhaustion": 10},
                "updates": {"reboot_pending": True, "pending_file_renames": 60, "pending_updates": [{"title": "26H2"}]},
                "duplicate_suites": ["Adobe After Effects (2026, 2027)"],
                "startup_items": [{"name": f"app{i}"} for i in range(15)],
            },
        }
        findings = glp.analyze_findings(scan)
        titles = " | ".join(f["title"] for f in findings)
        self.assertIn("Non-Paged Pool", titles)
        self.assertIn("Hardware disk errors", titles)
        self.assertIn("below rated speed", titles)
        self.assertIn("Realtek Wi-Fi", titles)
        self.assertIn("Wi-Fi range extender", titles)
        self.assertIn("USB 2.0", titles)
        self.assertIn("OEM motherboard", titles)
        self.assertIn("duplicate major app", titles)
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_macos_forensic_findings(self):
        scan = {
            "os": "macos",
            "path_audit": {"dead_entries": [], "duplicate_entries": []},
            "caches": [],
            "probe": {
                "volumes": [{"mount": "/", "used_gb": 450, "size_gb": 500, "free_gb": 50, "pct_used": 90.0}],
                "memory": {"swap_used_mb": 6144, "pressure": "35%"},
                "apfs_local_snapshots": ["snap1", "snap2", "snap3"],
                "orphaned_launch_agents": ["com.old.updater -> missing /Applications/Old.app"],
                "startup_items": [],
            },
        }
        titles = " | ".join(f["title"] for f in glp.analyze_findings(scan))
        self.assertIn("APFS local Time Machine snapshots", titles)
        self.assertIn("Heavy macOS swap usage", titles)
        self.assertIn("orphaned LaunchAgent", titles)

    def test_linux_forensic_findings(self):
        scan = {
            "os": "linux",
            "path_audit": {"dead_entries": [], "duplicate_entries": []},
            "caches": [],
            "probe": {
                "volumes": [{"mount": "/", "used_gb": 85, "size_gb": 100, "free_gb": 15, "pct_used": 85.0}],
                "memory": {"slab_unreclaim_mb": 3100},
                "journald_mb": 1400,
                "failed_units": ["docker.service"],
                "dmesg_hw_errors": ["blk_update_request: I/O error, dev nvme0n1"],
                "startup_items": [],
            },
        }
        titles = " | ".join(f["title"] for f in glp.analyze_findings(scan))
        self.assertIn("systemd journal", titles)
        self.assertIn("failed systemd", titles)
        self.assertIn("unreclaimable kernel slab", titles)
        self.assertIn("hardware/storage/GPU kernel error", titles)


class TestPlanApplyUndoAndWeighIn(unittest.TestCase):
    def test_quarantine_and_undo_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target_dir = root / "old_cache_folder"
            target_dir.mkdir()
            sample = target_dir / "junk.bin"
            sample.write_bytes(b"0" * 4096)

            unapproved_dir = root / "do_not_touch"
            unapproved_dir.mkdir()
            (unapproved_dir / "keep.txt").write_text("keep", encoding="utf-8")

            plan = {
                "schema": "glp.plan.v1",
                "actions": [
                    {"id": "f1", "kind": "quarantine_dir", "label": "old cache", "path": str(target_dir), "approved": True, "requires_admin": False},
                    {"id": "f2", "kind": "quarantine_dir", "label": "unapproved", "path": str(unapproved_dir), "approved": False, "requires_admin": False},
                    {"id": "f3", "kind": "delete_dir", "label": "home root", "path": str(Path.home()), "approved": True, "requires_admin": False},
                ],
            }
            snap_root = root / "snapshots"

            # Dry run leaves everything intact
            dry = glp.apply_plan(plan, execute=False, snapshot_root=snap_root)
            self.assertTrue(target_dir.exists())
            self.assertEqual(dry["results"][0]["status"], "dry_run_ok")
            self.assertEqual(dry["results"][1]["status"], "skipped_unapproved")
            self.assertEqual(dry["results"][2]["status"], "blocked_protected_path")

            # Execute moves approved folder to quarantine, skips unapproved & protected
            res = glp.apply_plan(plan, execute=True, snapshot_root=snap_root)
            self.assertFalse(target_dir.exists())
            self.assertTrue(unapproved_dir.exists())
            self.assertIsNotNone(res["snapshot_id"])
            self.assertEqual(res["total_freed_bytes"], 4096)

            # Undo restores quarantined folder completely
            undone = glp.undo_snapshot(res["snapshot_id"], execute=True, snapshot_root=snap_root)
            self.assertTrue(target_dir.exists())
            self.assertTrue(sample.exists())
            self.assertEqual(undone["results"][0]["status"], "restored")

    def test_weigh_in_delta(self):
        before = {
            "timestamp": "t1",
            "path_audit": {"dead_entries": ["a", "b"]},
            "findings": [{"title": "f1"}, {"title": "f2"}],
            "probe": {
                "volumes": [{"mount": "/", "free_gb": 100.0, "pct_used": 80.0}],
                "startup_items": [{"name": "a"}, {"name": "b"}, {"name": "c"}],
            },
        }
        after = {
            "timestamp": "t2",
            "path_audit": {"dead_entries": []},
            "findings": [{"title": "f2"}],
            "probe": {
                "volumes": [{"mount": "/", "free_gb": 145.5, "pct_used": 71.0}],
                "startup_items": [{"name": "a"}],
            },
        }
        delta = glp.compute_weigh_in(before, after)
        self.assertEqual(delta["volumes"][0]["freed_gb"], 45.5)
        self.assertEqual(delta["startup_items"]["delta"], -2)
        self.assertEqual(delta["dead_path_entries"]["delta"], -2)
        self.assertEqual(delta["findings_resolved"], ["f1"])


if __name__ == "__main__":
    unittest.main()

"""Selected-process page-accounting evidence, authored fixtures and one owned Linux read."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "procfs_census.py"
HEADER = "1000-9000 ---p 00000000 00:00 0 [rollup]\n"
ROLLUP = HEADER + "Rss: 24 kB\nPss: 16 kB\nPrivate_Clean: 4 kB\nPrivate_Dirty: 8 kB\nPrivate_Hugetlb: 0 kB\nSwap: 2 kB\nSwapPss: 1 kB\n"


def stat_line(pid, parent, start, name="codex"):
    return f"{pid} ({name}) " + " ".join(["S", str(parent)] + ["0"] * 17 + [str(start), "4096", "1"]) + "\n"


class ResidentDetail(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("procfs_census_detail_test", SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.temp = tempfile.TemporaryDirectory(dir=os.environ["PROCFS_TEST_ROOT"])
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        boot = self.root / "sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("00000000-0000-4000-8000-000000000001\n")

    def process(self, pid, parent=1, start=100, name="codex", rollup=ROLLUP):
        path = self.root / str(pid)
        path.mkdir()
        (path / "stat").write_text(stat_line(pid, parent, start, name))
        (path / "status").write_text(f"Pid: {pid}\nVmRSS: 32 kB\nVmSize: 64 kB\n")
        if rollup is not None:
            (path / "smaps_rollup").write_text(rollup)
        return path

    def query(self, *args):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), "--proc-root", str(self.root),
                               "--image", "codex", *args], capture_output=True, text=True,
                              creationflags=0x08000000 if os.name == "nt" else 0, timeout=20)

    def test_cli_reports_proportional_private_hugetlb_and_swap_separately(self):
        self.process(10)
        self.process(20, 10, 200, "worker")
        output = self.query("--smaps-rollup", "--json")
        self.assertEqual(output.returncode, 0, output.stderr)
        report = json.loads(output.stdout)
        self.assertEqual(report["resident_detail_source"], "smaps_rollup")
        self.assertEqual([r["pid"] for r in report["processes"]], [10, 20])
        for row in report["processes"]:
            detail = row["resident_detail"]
            self.assertEqual(detail["state"], "observed")
            self.assertEqual(detail["rss_bytes"], 24 * 1024)
            self.assertEqual(detail["pss_bytes"], 16 * 1024)
            self.assertEqual(detail["private_resident_bytes"], 12 * 1024)
            self.assertEqual(detail["private_hugetlb_bytes"], 0)
            self.assertEqual(detail["swap_bytes"], 2 * 1024)
            self.assertEqual(detail["swap_pss_bytes"], 1024)
            self.assertIsNone(row["private_committed_bytes"])
            self.assertEqual(row["rss_bytes"], 32 * 1024)
        text = self.query("--smaps-rollup")
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("PSS BYTES", text.stdout)
        self.assertIn("PRIVATE RESIDENT BYTES", text.stdout)

    def test_missing_detail_is_unknown_zero_is_measured_and_duplicate_flag_refuses(self):
        self.process(10, rollup=None)
        self.process(20, start=200, rollup=ROLLUP.replace("16 kB", "0 kB"))
        output = self.query("--smaps-rollup", "--json")
        self.assertEqual(output.returncode, 0, output.stderr)
        rows = json.loads(output.stdout)["processes"]
        self.assertEqual(rows[0]["resident_detail"]["state"], "unavailable")
        self.assertIsNone(rows[0]["resident_detail"]["pss_bytes"])
        self.assertEqual(rows[1]["resident_detail"]["pss_bytes"], 0)
        output = self.query("--smaps-rollup", "--smaps-rollup", "--json")
        self.assertEqual(output.returncode, 2)
        self.assertEqual(output.stdout, "")

    def test_default_and_unselected_processes_never_read_rollup(self):
        self.process(10)
        self.process(99, start=900, name="unrelated")
        original = self.module.read_text
        reads = []

        def read(path, limit):
            if path.name == "smaps_rollup":
                reads.append(path.parent.name)
                self.assertNotEqual(path.parent.name, "99")
            return original(path, limit)

        with mock.patch.object(self.module, "read_text", side_effect=read):
            plain = self.module.collect(self.root, "codex")
            self.assertEqual(reads, [])
            self.assertNotIn("resident_detail", plain["processes"][0])
            report = self.module.collect(self.root, "codex", smaps_rollup=True)
        self.assertEqual(reads, ["10"])
        self.assertEqual(report["processes"][0]["resident_detail"]["state"], "observed")

    def test_bad_units_duplicates_missing_overflow_and_aggregate_remain_unknown(self):
        self.assertEqual(self.module.parse_rollup(ROLLUP)["private_resident_bytes"], 12 * 1024)
        bad = ROLLUP.replace("Pss: 16 kB", "Pss: 16 MB").replace("Private_Clean: 4 kB", "Private_Clean: 4 kB\nPrivate_Clean: 4 kB")
        parsed = self.module.parse_rollup(bad)
        self.assertIsNone(parsed["pss_bytes"])
        self.assertIsNone(parsed["private_resident_bytes"])
        self.assertIsNone(self.module.parse_rollup(HEADER)["pss_bytes"])
        large = ROLLUP.replace("4 kB", "18014398509481983 kB").replace("8 kB", "18014398509481983 kB")
        self.assertIsNone(self.module.parse_rollup(large)["private_resident_bytes"])
        self.assertIsNone(self.module.parse_rollup(ROLLUP.replace("16 kB", "18446744073709551615 kB"))["pss_bytes"])
        with self.assertRaises(ValueError):
            self.module.parse_rollup("1000-9000 /authored/mapping\nPss: 1 kB\n")

    def test_changed_generation_during_read_discards_all_detail(self):
        identity = stat_line(10, 1, 100)
        values = [identity, "Pid: 10\nVmRSS: 32 kB\n", ROLLUP, stat_line(10, 1, 200)]
        with mock.patch.object(self.module, "read_text", side_effect=values), mock.patch.object(self.module, "executable", return_value="/authored/codex"):
            row = self.module.read_process(self.root, 10, smaps_rollup=True)
        self.assertEqual(row["state"], "changed")
        self.assertEqual(row["resident_detail"]["state"], "changed")
        self.assertIsNone(row["resident_detail"]["pss_bytes"])
        self.assertIsNone(row["rss_bytes"])
        with mock.patch.object(self.module, "read_text", side_effect=[identity, "Pid: 10\n", ROLLUP, identity]), mock.patch.object(self.module, "executable", side_effect=["/authored/codex", "/changed/codex"]):
            row = self.module.read_process(self.root, 10, smaps_rollup=True)
        self.assertEqual(row["resident_detail"]["state"], "changed")
        self.assertIsNone(row["resident_detail"]["pss_bytes"])

    def test_changed_selected_identity_and_unavailable_original_cannot_inherit_detail(self):
        self.process(10)
        original = self.module.read_process

        def change(root, pid, smaps_rollup=False):
            row = original(root, pid, smaps_rollup=smaps_rollup)
            if smaps_rollup:
                row["start_ticks"] = "999"
            return row

        with mock.patch.object(self.module, "read_process", side_effect=change):
            report = self.module.collect(self.root, "codex", smaps_rollup=True)
        row = report["processes"][0]
        self.assertEqual(row["start_ticks"], "100")
        self.assertEqual(row["resident_detail"]["state"], "changed")
        self.assertIsNone(row["resident_detail"]["pss_bytes"])
        calls = []

        def unavailable(root, pid, smaps_rollup=False):
            calls.append(smaps_rollup)
            self.assertFalse(smaps_rollup)
            return {**original(root, pid), "state": "unavailable", "rss_bytes": None}

        with mock.patch.object(self.module, "read_process", side_effect=unavailable):
            report = self.module.collect(self.root, "codex", smaps_rollup=True)
        self.assertEqual(calls, [False])
        self.assertEqual(report["processes"][0]["resident_detail"]["state"], "unavailable")
        self.assertIsNone(report["processes"][0]["resident_detail"]["pss_bytes"])

    def test_invalid_and_oversized_rollup_do_not_replace_status_memory(self):
        path = self.process(10, rollup="not an aggregate\n")
        row = self.module.read_process(self.root, 10, smaps_rollup=True)
        self.assertEqual(row["resident_detail"]["state"], "invalid")
        self.assertEqual(row["rss_bytes"], 32 * 1024)
        (path / "smaps_rollup").write_text(HEADER + "x" * 65_536)
        row = self.module.read_process(self.root, 10, smaps_rollup=True)
        self.assertEqual(row["resident_detail"]["state"], "invalid")
        self.assertIsNone(row["resident_detail"]["pss_bytes"])
        (path / "smaps_rollup").write_text(HEADER + "Pss: 0 kB\n")
        row = self.module.read_process(self.root, 10, smaps_rollup=True)
        self.assertEqual(row["resident_detail"]["state"], "partial")
        self.assertEqual(row["resident_detail"]["pss_bytes"], 0)
        self.assertIsNone(row["resident_detail"]["private_resident_bytes"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "real page-accounting encounter runs on Linux")
    def test_owned_linux_process_has_generation_checked_proportional_memory(self):
        row = self.module.read_process(Path("/proc"), os.getpid(), smaps_rollup=True)
        self.assertEqual(row["state"], "observed")
        detail = row["resident_detail"]
        self.assertEqual(detail["state"], "observed")
        self.assertGreater(detail["pss_bytes"], 0)
        self.assertGreater(detail["private_resident_bytes"], 0)
        self.assertLessEqual(detail["pss_bytes"], detail["rss_bytes"])
        self.assertLessEqual(detail["private_resident_bytes"], detail["rss_bytes"])


if __name__ == "__main__":
    unittest.main()

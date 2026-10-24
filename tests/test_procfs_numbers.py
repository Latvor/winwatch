"""Oversized authored counters stay unknown without erasing other measurements."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "procfs_census.py"
HEADER = "1000-9000 ---p 00000000 00:00 0 [rollup]\n"


class ProcfsNumbers(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("procfs_number_test", SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def test_oversized_status_counter_does_not_erase_other_metrics(self):
        parsed = self.module.parse_status(
            "Pid: 10\nVmRSS: " + "9" * 5000 + " kB\nVmSize: 24 kB\nRssAnon: 0 kB\n", 10
        )
        self.assertIsNone(parsed["rss_bytes"])
        self.assertEqual(parsed["virtual_bytes"], 24 * 1024)
        self.assertEqual(parsed["rss_anon_bytes"], 0)

    def test_oversized_rollup_counter_leaves_other_detail_available(self):
        parsed = self.module.parse_rollup(
            HEADER + "Pss: " + "9" * 5000 + " kB\nRss: 24 kB\n"
            "Private_Clean: 4 kB\nPrivate_Dirty: 8 kB\nSwap: 0 kB\n"
        )
        self.assertIsNone(parsed["pss_bytes"])
        self.assertEqual(parsed["rss_bytes"], 24 * 1024)
        self.assertEqual(parsed["private_resident_bytes"], 12 * 1024)
        self.assertEqual(parsed["swap_bytes"], 0)

    def test_byte_boundary_and_long_leading_zeros(self):
        max_kb = (2**64 - 1) // 1024
        for digits, expected in [(str(max_kb), max_kb * 1024), (str(max_kb + 1), None),
                                 ("0" * 5000, 0), ("0" * 5000 + "1", 1024)]:
            with self.subTest(expected=expected):
                status = self.module.parse_status("Pid: 10\nVmRSS: " + digits + " kB\n", 10)
                rollup = self.module.parse_rollup(HEADER + "Pss: " + digits + " kB\n")
                self.assertEqual(status["rss_bytes"], expected)
                self.assertEqual(rollup["pss_bytes"], expected)

    def test_checked_process_keeps_partial_status_and_rollup(self):
        identity = "10 (codex) " + " ".join(["S", "1"] + ["0"] * 17 + ["100", "4096", "1"]) + "\n"
        status = "Pid: 10\nVmRSS: " + "9" * 5000 + " kB\nVmSize: 24 kB\n"
        rollup = HEADER + "Pss: " + "9" * 5000 + " kB\nRss: 24 kB\nPrivate_Clean: 0 kB\nPrivate_Dirty: 8 kB\n"
        with mock.patch.object(self.module, "read_text", side_effect=[identity, status, rollup, identity]), \
                mock.patch.object(self.module, "executable", return_value="/authored/codex"):
            row = self.module.read_process(Path("unused"), 10, smaps_rollup=True)
        self.assertEqual(row["state"], "observed")
        self.assertIsNone(row["rss_bytes"])
        self.assertEqual(row["virtual_bytes"], 24 * 1024)
        detail = row["resident_detail"]
        self.assertEqual(detail["state"], "partial")
        self.assertIsNone(detail["pss_bytes"])
        self.assertEqual(detail["rss_bytes"], 24 * 1024)
        self.assertEqual(detail["private_resident_bytes"], 8 * 1024)


if __name__ == "__main__":
    unittest.main()

"""Authored procfs fixtures and finite CLI encounters; no resident or WSL launch."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import importlib.util

SCRIPT = Path(__file__).resolve().parents[1] / "procfs_census.py"


def stat_line(pid, parent, start, name="codex", state="S"):
    fields = [state, str(parent)] + ["0"] * 17 + [str(start), "4096", "1"]
    return f"{pid} ({name}) " + " ".join(fields) + "\n"


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ["PROCFS_TEST_ROOT"])
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        boot = self.root / "sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("00000000-0000-4000-8000-000000000001\n")

    def process(self, pid, parent, start, name="codex", rss="12 kB", state="S"):
        root = self.root / str(pid)
        root.mkdir()
        (root / "stat").write_text(stat_line(pid, parent, start, name, state))
        (root / "status").write_text(f"Pid:\t{pid}\nVmRSS:\t{rss}\nVmSize:\t24 kB\n")
        return root

    def query(self, *extra):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--proc-root", str(self.root), "--image", "codex", "--json", *extra],
            capture_output=True, text=True,
            creationflags=0x08000000 if os.name == "nt" else 0, timeout=20,
        )

    def test_current_descendants_and_memory_units(self):
        self.process(10, 1, 100)
        self.process(20, 10, 200, "worker (authored)")
        self.process(30, 20, 300)
        self.process(40, 10, 50, "reused-parent")
        output = self.query()
        self.assertEqual(output.returncode, 0, output.stderr)
        report = json.loads(output.stdout)
        self.assertEqual(report["schema"], "winwatch.procfs-census/v1")
        self.assertEqual(report["source"], "configured-root")
        self.assertEqual(report["selected_roots"], 2)
        self.assertEqual([p["pid"] for p in report["processes"]], [10, 20, 30])
        row = report["processes"][1]
        self.assertEqual(row["parent_link"], "birth-compatible")
        self.assertEqual(row["rss_bytes"], 12288)
        self.assertEqual(row["virtual_bytes"], 24576)
        self.assertIsNone(row["private_committed_bytes"])
        self.assertNotIn("cmdline", row)

    def test_null_memory_is_distinct_from_a_successful_zero(self):
        self.process(10, 1, 100, rss="not a reading")
        self.process(20, 1, 200, rss="0 kB")
        output = self.query()
        self.assertEqual(output.returncode, 0, output.stderr)
        rows = json.loads(output.stdout)["processes"]
        self.assertIsNone(rows[0]["rss_bytes"])
        self.assertEqual(rows[1]["rss_bytes"], 0)

    def test_empty_is_dated_and_failed_enumeration_is_not_empty(self):
        output = self.query()
        self.assertEqual(output.returncode, 0, output.stderr)
        report = json.loads(output.stdout)
        self.assertEqual(report["processes"], [])
        self.assertLessEqual(report["started_at"], report["finished_at"])
        self.assertEqual(len(list(self.root.iterdir())), 1)
        (self.root / "sys/kernel/random/boot_id").unlink()
        output = self.query()
        self.assertEqual(output.returncode, 1)
        self.assertEqual(output.stdout, "")


class ModelTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("procfs_census", SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def row(self, pid, parent, start, state="observed", image="worker"):
        return {"pid": pid, "parent_pid": parent, "start_ticks": str(start), "state": state, "image": image}

    def test_pid_reuse_unknown_parent_self_and_cycle_are_not_ancestry(self):
        rows = {1:self.row(1,0,10,image="codex"), 2:self.row(2,1,5),
                3:self.row(3,1,30,state="unavailable"), 4:self.row(4,99,40), 5:self.row(5,5,50)}
        links = self.module.parent_links(rows)
        self.assertEqual(links, {1:"no-parent",2:"newer-parent",3:"unknown",4:"missing-parent",5:"self"})
        rows = {1:self.row(1,2,10,image="codex"), 2:self.row(2,1,10), 3:self.row(3,2,20)}
        selected, _ = self.module.select(rows,"codex")
        self.assertEqual([r["pid"] for r in selected], [1])
        self.assertEqual(selected[0]["parent_link"],"cycle")

    def test_generation_parent_exec_and_exit_rechecks(self):
        before = self.module.parse_stat(stat_line(10,1,100,"name ) has ( spaces"),10)
        self.assertEqual(before["start"],100)
        self.assertEqual(self.module.parse_stat(stat_line(1,0,0),1)["start"],0)
        self.assertTrue(self.module.stable(before,before,"old","old"))
        for after in [{**before,"start":200},{**before,"parent":2},{**before,"comm":"other"},
                      {**before,"state":"Z"},{**before,"state":"X"}]:
            self.assertFalse(self.module.stable(before,after,"old","old"))
        self.assertFalse(self.module.stable(before,before,"old","new"))
        with self.assertRaises(ValueError):self.module.parse_stat(stat_line(11,1,100),10)
        with self.assertRaises(ValueError):self.module.parse_stat("10 (a) S 1",10)

    def test_missing_duplicate_bad_units_and_overflow_are_unknown(self):
        parsed = self.module.parse_status("Pid: 10\nVmRSS: 12 kB\nVmRSS: 12 kB\nVmSize: 4 MB\nRssAnon: 0 kB\nRssFile: 18446744073709551615 kB\n",10)
        self.assertIsNone(parsed["rss_bytes"])
        self.assertIsNone(parsed["virtual_bytes"])
        self.assertIsNone(parsed["rss_file_bytes"])
        self.assertIsNone(parsed["rss_shmem_bytes"])
        self.assertEqual(parsed["rss_anon_bytes"],0)
        for status in ["VmRSS: 1 kB\n","Pid: 11\nVmRSS: 1 kB\n","Pid: 10\nPid: 10\nVmRSS: 1 kB\n"]:
            with self.assertRaises(ValueError):self.module.parse_status(status,10)

    def test_selection_and_enumeration_are_bounded(self):
        rows = {1:self.row(1,0,10,image="codex"),2:self.row(2,1,20)}
        with self.assertRaises(ValueError):self.module.select(rows,"codex",1)
        self.assertEqual(self.module.select(rows,"CODEX"),([],0))
        with tempfile.TemporaryDirectory(dir=os.environ["PROCFS_TEST_ROOT"]) as name:
            root=Path(name);boot=root/"sys/kernel/random/boot_id";boot.parent.mkdir(parents=True)
            boot.write_text("00000000-0000-4000-8000-000000000001")
            (root/"1").mkdir()
            with mock.patch.object(self.module,"MAX_ROWS",0):
                with self.assertRaisesRegex(ValueError,"enumerated"):self.module.collect(root,"codex")
            with mock.patch.object(self.module,"QUERY_SECONDS",-1):
                with self.assertRaisesRegex(ValueError,"budget"):self.module.collect(root,"codex")

    def test_unreadable_or_changed_metadata_keeps_no_memory(self):
        identity=self.module.parse_stat(stat_line(10,1,100),10)
        with mock.patch.object(self.module,"read_text",side_effect=[stat_line(10,1,100),"Pid: 10\nVmRSS: 12 kB\n",stat_line(10,1,200)]), mock.patch.object(self.module,"executable",return_value="/authored/codex"):
            row=self.module.read_process(Path("unused"),10)
        self.assertEqual(row["state"],"changed")
        self.assertIsNone(row["rss_bytes"])
        with mock.patch.object(self.module,"read_text",side_effect=PermissionError), mock.patch.object(self.module,"executable",return_value="/authored/codex"):
            row=self.module.read_process(Path("unused"),10)
        self.assertEqual(row["state"],"unavailable")
        self.assertEqual(row["image"],"codex")
        self.assertIsNone(row["start_ticks"])
        self.assertEqual(self.module.image_name("/authored/codex (deleted)",identity),("codex","exe-link-deleted"))

    def test_bad_selectors_refuse_before_a_reading(self):
        for args in [[],["--image",""],["--image","../codex"],["--image","co*"],
                     ["--image","codex","--image","other"],["--image","codex","--js"]]:
            with mock.patch("sys.stderr"), self.assertRaises(SystemExit) as exited:
                self.module.main(args)
            self.assertEqual(exited.exception.code,2)

    @unittest.skipUnless(sys.platform.startswith("linux"),"real procfs encounter runs on Linux")
    def test_real_owned_parent_and_child_have_generation_and_memory(self):
        child=subprocess.Popen([sys.executable,"-c","import sys; sys.stdin.buffer.read()"],stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+5
            while True:
                parent=self.module.read_process(Path("/proc"),os.getpid())
                row=self.module.read_process(Path("/proc"),child.pid)
                if row["rss_bytes"]:
                    break
                self.assertLess(time.monotonic(),deadline)
                self.assertIsNone(child.poll());time.sleep(.01)
            self.assertEqual(row["state"],"observed")
            self.assertEqual(row["parent_pid"],os.getpid())
            self.assertGreater(int(row["start_ticks"]),0)
            self.assertGreater(row["rss_bytes"],0)
            self.assertEqual(self.module.parent_links({os.getpid():parent,child.pid:row})[child.pid],"birth-compatible")
            child.stdin.close();self.assertEqual(child.wait(timeout=10),0)
        finally:
            if child.poll() is None:child.kill()
            child.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()

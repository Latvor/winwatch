"""Finite, read-only Linux procfs process memory and current descendant observations.

Run with Python 3.10+ in the Linux environment being measured. No subprocesses,
command lines, environments, account homes or resident records are read.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
import uuid

MAX_ROWS = 65_536
MAX_SELECTED = 4096
QUERY_SECONDS = 10
MEMORY_FIELDS = {
    "VmRSS": "rss_bytes", "VmSize": "virtual_bytes", "RssAnon": "rss_anon_bytes",
    "RssFile": "rss_file_bytes", "RssShmem": "rss_shmem_bytes",
}
ROLLUP_FIELDS = {
    "Rss": "rss_bytes", "Pss": "pss_bytes", "Private_Clean": "private_clean_bytes",
    "Private_Dirty": "private_dirty_bytes", "Private_Hugetlb": "private_hugetlb_bytes",
    "Swap": "swap_bytes", "SwapPss": "swap_pss_bytes",
}
DETAIL_FIELDS = ["rss_bytes", "pss_bytes", "private_resident_bytes", "private_hugetlb_bytes",
                 "swap_bytes", "swap_pss_bytes"]


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def read_text(path, limit):
    # Only named procfs metadata files are opened. The executable link is read as a link, never followed.
    if path.is_symlink():
        raise ValueError("metadata link refused")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("metadata exceeds its byte limit")
    return data.decode("utf-8")


def parse_stat(text, pid):
    left, right = text.find(" ("), text.rfind(") ")
    if left < 1 or right <= left or text[:left] != str(pid):
        raise ValueError("malformed process identity")
    fields = text[right + 2:].split()
    if len(fields) < 22 or len(fields[0]) != 1 or fields[0] not in "RSDZTWtXxKPI":
        raise ValueError("malformed process stat")
    parent, start = fields[1], fields[19]
    if not parent.isascii() or not parent.isdecimal() or not start.isascii() or not start.isdecimal():
        raise ValueError("malformed generation")
    parent, start = int(parent), int(start)
    if parent > 2**32 - 1 or not 0 <= start <= 2**64 - 1:
        raise ValueError("generation out of range")
    return {"pid": pid, "parent": parent, "start": start, "comm": text[left + 2:right], "state": fields[0]}


def kilobytes_to_bytes(value):
    match = re.fullmatch(r"([0-9]+)\s+kB", value)
    if match is None:
        return None
    # Bound conversion itself, including on Python versions with a decimal digit limit.
    digits = match[1].lstrip("0") or "0"
    maximum = (2**64 - 1) // 1024
    if len(digits) > len(str(maximum)):
        return None
    size = int(digits)
    return size * 1024 if size <= maximum else None


def parse_status(text, pid):
    values = {}
    for line in text.splitlines():
        name, sep, value = line.partition(":")
        if sep and (name in MEMORY_FIELDS or name == "Pid"):
            values.setdefault(name, []).append(value.strip())
    if values.get("Pid") != [str(pid)]:
        raise ValueError("status PID is missing, duplicated or changed")
    out = {}
    for key, name in MEMORY_FIELDS.items():
        found = values.get(key, [])
        out[name] = kilobytes_to_bytes(found[0]) if len(found) == 1 else None
    return out


def parse_rollup(text):
    lines = text.splitlines()
    if not lines or not re.fullmatch(r"[0-9a-fA-F]+-[0-9a-fA-F]+\s+[-rwxps]+\s+"
                                     r"[0-9a-fA-F]+\s+[0-9a-fA-F]+:[0-9a-fA-F]+\s+"
                                     r"[0-9]+\s+\[rollup\]", lines[0].strip()):
        raise ValueError("not a smaps aggregate")
    values = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep and name in ROLLUP_FIELDS:
            values.setdefault(name, []).append(value.strip())
    out = {}
    for key, name in ROLLUP_FIELDS.items():
        found = values.get(key, [])
        out[name] = kilobytes_to_bytes(found[0]) if len(found) == 1 else None
    private = [out.pop("private_clean_bytes"), out.pop("private_dirty_bytes")]
    total = sum(private) if all(value is not None for value in private) else None
    out["private_resident_bytes"] = total if total is not None and total <= 2**64 - 1 else None
    return out


def empty_detail(state):
    return {"state": state, "sampled_at": stamp(), **{name: None for name in DETAIL_FIELDS}}


def executable(root):
    try:
        return os.readlink(root / "exe")
    except OSError:
        return None


def image_name(link, identity):
    if link:
        image = link.rsplit("/", 1)[-1]
        if image.endswith(" (deleted)"):
            return image[:-10], "exe-link-deleted"
        return image, "exe-link"
    return (identity["comm"], "comm") if identity else (None, "unavailable")


def stable(before, after, old_link, new_link):
    return (
        all(before[k] == after[k] for k in ["pid", "parent", "start", "comm"])
        and before["state"] not in "ZXx" and after["state"] not in "ZXx"
        and old_link == new_link
    )


def read_process(root, pid, smaps_rollup=False):
    row = {"pid": pid, "parent_pid": None, "start_ticks": None, "state": "unavailable",
           "sampled_at": None, "private_committed_bytes": None,
           **{name: None for name in MEMORY_FIELDS.values()}}
    if smaps_rollup:
        row["resident_detail"] = empty_detail("unavailable")
    path = root / str(pid)
    before = None
    try:
        before = parse_stat(read_text(path / "stat", 16_384), pid)
        row.update(parent_pid=before["parent"], start_ticks=str(before["start"]))
    except (OSError, ValueError, UnicodeError):
        pass
    link = executable(path)
    row["image"], row["image_source"] = image_name(link, before)
    if before:
        memory = {}
        try:
            memory = parse_status(read_text(path / "status", 65_536), pid)
        except (OSError, ValueError, UnicodeError):
            pass
        detail = empty_detail("unavailable") if smaps_rollup else None
        if smaps_rollup:
            try:
                parsed = parse_rollup(read_text(path / "smaps_rollup", 65_536))
                detail.update(parsed, state="observed" if all(v is not None for v in parsed.values()) else "partial")
            except OSError:
                pass
            except (ValueError, UnicodeError):
                detail["state"] = "invalid"
        try:
            after = parse_stat(read_text(path / "stat", 16_384), pid)
            if stable(before, after, link, executable(path)):
                row.update(state="observed", **memory)
                if smaps_rollup:
                    row["resident_detail"] = detail
            elif after["state"] in "ZXx":
                row["state"] = "exited"
            else:
                row["state"] = "changed"
        except (OSError, ValueError, UnicodeError):
            pass
    row["sampled_at"] = stamp()
    if smaps_rollup:
        if row["state"] != "observed":
            row["resident_detail"] = empty_detail(row["state"])
        row["resident_detail"]["sampled_at"] = row["sampled_at"]
    return row


def parent_links(rows):
    links = {}
    for pid, row in rows.items():
        parent = rows.get(row["parent_pid"])
        if row["parent_pid"] == 0:
            link = "no-parent"
        elif row["parent_pid"] == pid:
            link = "self"
        elif row["state"] != "observed":
            link = "unknown"
        elif parent is None:
            link = "missing-parent"
        elif parent["state"] != "observed":
            link = "unknown"
        elif int(parent["start_ticks"]) > int(row["start_ticks"]):
            link = "newer-parent"
        else:
            link = "birth-compatible"
        links[pid] = link
    done = set()
    for pid in rows:
        path, positions = [], {}
        cursor = pid
        while cursor not in done and links.get(cursor) == "birth-compatible":
            if cursor in positions:
                for member in path[positions[cursor]:]:
                    links[member] = "cycle"
                break
            positions[cursor] = len(path)
            path.append(cursor)
            cursor = rows[cursor]["parent_pid"]
        done.update(path)
    return links


def select(rows, image, limit=MAX_SELECTED):
    links = parent_links(rows)
    roots = {pid for pid, row in rows.items() if row["image"] == image}
    children = {}
    for pid, row in rows.items():
        if links[pid] == "birth-compatible":
            children.setdefault(row["parent_pid"], []).append(pid)
    pending, seen = list(roots), set()
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        if len(seen) > limit:
            raise ValueError("selected rows exceed the limit")
        pending.extend(children.get(pid, []))
    return [{**rows[pid], "selected_root": pid in roots, "parent_link": links[pid]}
            for pid in sorted(seen)], len(roots)


def collect(root, image, source="configured-root", smaps_rollup=False):
    started_at, deadline = stamp(), time.monotonic() + QUERY_SECONDS
    boot_id = str(uuid.UUID(read_text(root / "sys/kernel/random/boot_id", 128).strip()))
    try:
        pid_namespace = os.readlink(root / "self/ns/pid")
    except OSError:
        pid_namespace = None
    pids = []
    with os.scandir(root) as entries:
        for entry in entries:
            if time.monotonic() > deadline:
                raise ValueError("enumeration exceeded its query budget")
            if entry.name.isascii() and entry.name.isdecimal() and str(int(entry.name)) == entry.name:
                if entry.is_dir(follow_symlinks=False):
                    if not 0 < int(entry.name) <= 2**32 - 1:
                        raise ValueError("process ID out of range")
                    pids.append(int(entry.name))
                    if len(pids) > MAX_ROWS:
                        raise ValueError("enumerated rows exceed the limit")
    rows = {}
    for pid in sorted(pids):
        if time.monotonic() > deadline:
            raise ValueError("process reads exceeded their query budget")
        rows[pid] = read_process(root, pid)
    processes, roots = select(rows, image)
    if smaps_rollup:
        for row in processes:
            if time.monotonic() > deadline:
                raise ValueError("resident detail exceeded its query budget")
            row["resident_detail"] = empty_detail("unavailable")
            if row["state"] != "observed":
                continue
            current = read_process(root, row["pid"], smaps_rollup=True)
            if (current["state"] == "observed" and all(current[k] == row[k] for k in
                    ["pid", "parent_pid", "start_ticks", "image", "image_source"])):
                row.update(current)
            else:
                state = current["state"] if current["state"] != "observed" else "changed"
                row["resident_detail"] = empty_detail(state)
    if time.monotonic() > deadline:
        raise ValueError("process census exceeded its query budget")
    return {"schema": "winwatch.procfs-census/v1", "platform": "linux-procfs", "source": source,
            **({"resident_detail_source": "smaps_rollup"} if smaps_rollup else {}),
            "started_at": started_at, "finished_at": stamp(), "boot_id": boot_id,
            "pid_namespace": pid_namespace,
            "collector_pid": os.getpid(), "image_filter": image, "enumerated": len(rows),
            "identity_unavailable": sum(row["state"] != "observed" for row in rows.values()),
            "rss_unavailable": sum(row["rss_bytes"] is None for row in rows.values()),
            "selected_roots": roots, "processes": processes}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--image", required=True, help="exact executable basename, case sensitive")
    parser.add_argument("--proc-root", type=Path, help="explicit procfs root, labelled configured-root")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--smaps-rollup", action="store_true",
                        help="read selected processes' proportional/private resident memory")
    argv = sys.argv[1:] if argv is None else argv
    for flag in ["--image", "--proc-root", "--json", "--smaps-rollup"]:
        if sum(arg == flag or arg.startswith(flag + "=") for arg in argv) > 1:
            parser.error(f"duplicate {flag}")
    args = parser.parse_args(argv)
    if (not args.image or len(args.image) > 260 or args.image in [".", ".."]
            or any(c in args.image for c in "/\\*?:") or any(ord(c) < 32 for c in args.image)):
        parser.error("--image requires an exact image basename")
    if args.proc_root is None and not sys.platform.startswith("linux"):
        parser.error("live collection requires Linux; an explicit --proc-root labels a fixture/root reading")
    try:
        report = collect(args.proc_root or Path("/proc"), args.image,
                         "configured-root" if args.proc_root is not None else "live-procfs", args.smaps_rollup)
    except (OSError, ValueError, UnicodeError) as error:
        print(f"procfs census unavailable: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, ensure_ascii=True, allow_nan=False))
    else:
        print(f"Procfs {report['started_at']} .. {report['finished_at']}; "
              f"{report['selected_roots']} image matches, {len(report['processes'])} selected rows")
        print("PID\tPARENT\tSTART TICKS\tRSS BYTES\tVIRTUAL BYTES\tPARENT LINK\tIMAGE" +
              ("\tDETAIL STATE\tPSS BYTES\tPRIVATE RESIDENT BYTES" if args.smaps_rollup else ""))
        for row in report["processes"]:
            columns = [str(row[key]) for key in ["pid", "parent_pid", "start_ticks", "rss_bytes",
                                                "virtual_bytes", "parent_link"]]
            columns.append(json.dumps(row["image"], ensure_ascii=True))
            if args.smaps_rollup:
                columns.extend(str(row["resident_detail"][key]) for key in
                               ["state", "pss_bytes", "private_resident_bytes"])
            print("\t".join(columns))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

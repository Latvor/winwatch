"""Exercise the workflow's entrypoint against authored source and Git ranges."""
import contextlib
import fnmatch
import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import process_start_check as check
import process_start_event as event

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/process-starts.yml'
BEFORE = 'a' * 40
CURRENT = 'b' * 40


class EventTests(unittest.TestCase):
    def invoke(self, root, name, payload, ref='refs/heads/main'):
        event_path = root / 'event.json'
        event_path.write_text(json.dumps(payload), encoding='utf-8')
        environment = {'GITHUB_EVENT_NAME': name, 'GITHUB_EVENT_PATH': str(event_path), 'GITHUB_REF': ref}
        with contextlib.redirect_stdout(io.StringIO()):
            return event.main(['--root', str(root)], environment)

    def fixture(self, root, source, path='launch.py'):
        (root/path).write_text(source, encoding='utf-8')
        calls = []
        def git(_root, *args):
            calls.append(args)
            if args == ('ls-files', '-z'):
                return path.encode() + b'\0'
            if args[:2] == ('cat-file', '-t'):
                return b'tree\n' if args[2].endswith('^{tree}') else b'commit\n'
            if args[:1] == ('merge-base',):
                return (BEFORE if args[1] == BEFORE else CURRENT).encode() + b'\n'
            if args[:1] == ('diff',):
                return path.encode() + b'\0' if args[-2] in (BEFORE, BEFORE + '^{tree}') else b''
            return b''
        return calls, git

    def test_workflow_includes_main_pushes(self):
        text = WORKFLOW.read_text(encoding='utf-8')
        push = re.search(r'(?m)^  push:\n((?:^    .*\n)*)', text)
        self.assertIsNotNone(push)
        def filters(key, default):
            match = re.search(r'(?m)^    '+key+r': \[([^\]]*)\]', push[1])
            return [value.strip().strip('"\'') for value in match[1].split(',')] if match else default
        self.assertTrue(any(fnmatch.fnmatchcase('main', p) for p in filters('branches', ['**'])))
        self.assertFalse(any(fnmatch.fnmatchcase('main', p) for p in filters('branches-ignore', [])))

    def test_main_push_checks_received_starts_when_origin_main_already_equals_head(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls, git = self.fixture(root, 'import subprocess\nsubprocess.run(["git"])\n')
            with patch.object(check, 'git', side_effect=git):
                self.assertEqual(self.invoke(root, 'push', {'before': BEFORE}), 1)
            self.assertIn(('diff', '--name-only', '-z', '--diff-filter=ACMRT', BEFORE + '^{tree}', '--'), calls)
            self.assertFalse(any(call[0] == 'merge-base' for call in calls))

    def test_main_push_accepts_a_windowless_received_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls, git = self.fixture(root, 'import subprocess\nsubprocess.run(["git"], creationflags=0x08000000)\n')
            with patch.object(check, 'git', side_effect=git):
                self.assertEqual(self.invoke(root, 'push', {'before': BEFORE}), 0)
            self.assertIn(('diff', '--name-only', '-z', '--diff-filter=ACMRT', BEFORE + '^{tree}', '--'), calls)
            self.assertFalse(any(call[0] == 'merge-base' for call in calls))

    def test_branch_push_still_checks_the_whole_branch_against_main(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls, git = self.fixture(root, 'pass\n')
            with patch.object(check, 'git', side_effect=git):
                self.assertEqual(self.invoke(root, 'push', {'before': BEFORE}, 'refs/heads/feature'), 0)
            self.assertIn(('merge-base', 'origin/main', 'HEAD'), calls)

    def test_pull_request_and_merge_group_use_their_receiving_bases(self):
        for name, payload in [('pull_request', {'pull_request': {'base': {'sha': BEFORE}}}),
                              ('merge_group', {'merge_group': {'base_sha': BEFORE}})]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                calls, git = self.fixture(root, 'import subprocess\nsubprocess.run(["git"])\n')
                with patch.object(check, 'git', side_effect=git):
                    self.assertEqual(self.invoke(root, name, payload), 1)
                self.assertIn(('merge-base', BEFORE, 'HEAD'), calls)

    def test_first_main_push_inspects_all_sources_without_a_previous_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls, git = self.fixture(root, 'import subprocess\nsubprocess.run(["git"])\n')
            with patch.object(check, 'git', side_effect=git):
                self.assertEqual(self.invoke(root, 'push', {'before': '0'*40}), 1)
            self.assertFalse(any(call[0] == 'merge-base' for call in calls))

    def test_missing_or_malformed_event_bases_fail_closed(self):
        for payload in ({}, {'before': 'not-a-commit'}):
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                calls, git = self.fixture(root, 'pass\n')
                with patch.object(check, 'git', side_effect=git):
                    self.assertEqual(self.invoke(root, 'push', payload), 2)
                self.assertFalse(calls)


class LinkedSourceReceivingTests(unittest.TestCase):
    SAFE = 'import subprocess\nsubprocess.run(["git"],creationflags=0x08000000)\n'
    UNSAFE = 'import subprocess\nsubprocess.run(["git"])\n'

    def link(self, path, target, directory=False):
        try:
            path.symlink_to(target, target_is_directory=directory)
        except OSError as error:
            if getattr(error, 'winerror', None) == 1314:
                self.skipTest('symlink creation requires Windows developer mode or privilege')
            raise

    def base(self, root):
        check.git(root, 'add', '.')
        self.assertTrue(check.git(root, 'ls-files', '--stage', '-z', '--', 'launch.py').startswith(b'120000 '))
        return check.git(root, 'write-tree').decode().strip()

    def receive(self, root, base):
        # Workflow payloads live outside the checkout's inventoried files.
        # An untracked payload here would hide a deletion-only source range.
        payload = root / '.git' / 'event.json'
        payload.write_text(json.dumps({'before': base}), encoding='utf-8')
        environment = dict(GITHUB_EVENT_NAME='push', GITHUB_EVENT_PATH=str(payload),
                           GITHUB_REF='refs/heads/main')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = event.main(['--root', str(root)], environment)
        return code, output.getvalue()

    def test_unchanged_source_links_receive_target_edits_retargets_and_deletion(self):
        for shape in ('content', 'retarget', 'directory', 'delete'):
            for staged in (False, True):
                with self.subTest(shape=shape, staged=staged), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    check.git(root, 'init', '--quiet')
                    check.git(root, 'config', 'core.symlinks', 'true')
                    payload = root / 'payload.txt'
                    payload.write_text(self.SAFE, encoding='utf-8')
                    if shape == 'retarget':
                        (root / 'unsafe.txt').write_text(self.UNSAFE, encoding='utf-8')
                        self.link(root / 'bridge', payload.name)
                        self.link(root / 'launch.py', 'bridge')
                    elif shape == 'directory':
                        for name, text in (('before', self.SAFE), ('after', self.UNSAFE)):
                            (root / name).mkdir()
                            (root / name / 'body.txt').write_text(text, encoding='utf-8')
                        self.link(root / 'bridge', 'before', directory=True)
                        self.link(root / 'launch.py', str(Path('bridge') / 'body.txt'))
                    else:
                        self.link(root / 'launch.py', payload.name)
                    self.assertEqual((root / 'launch.py').read_text(encoding='utf-8'), self.SAFE)
                    base = self.base(root)
                    if shape == 'content':
                        payload.write_text(self.UNSAFE, encoding='utf-8')
                    elif shape in ('retarget', 'directory'):
                        (root / 'bridge').unlink()
                        self.link(root / 'bridge', 'unsafe.txt' if shape == 'retarget' else 'after',
                                  directory=shape == 'directory')
                    else:
                        payload.unlink()
                    if staged:
                        check.git(root, 'add', '-A')
                    self.assertEqual(check.git(root, 'diff', '--name-only', base, '--', 'launch.py'), b'')
                    if shape == 'delete':
                        self.assertEqual(check.git(root, 'diff', '--name-only', '--diff-filter=ACMRT',
                                                   base, '--'), b'')
                        self.assertEqual(check.git(root, 'ls-files', '--others', '--exclude-standard', '-z'), b'')
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertTrue(check.main(['--root', str(root), '--all']))
                    code, output = self.receive(root, base)
                    self.assertEqual(code, 1, 'changed linked contents escaped receiving: '+output)
                    self.assertIn('launch.py:', output)

    def test_safe_target_changes_and_unrelated_changes_remain_accepted(self):
        for related in (False, True):
            for staged in (False, True):
                with self.subTest(related=related, staged=staged), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    check.git(root, 'init', '--quiet')
                    check.git(root, 'config', 'core.symlinks', 'true')
                    payload = root / 'payload.txt'
                    payload.write_text(self.SAFE if related else self.UNSAFE, encoding='utf-8')
                    self.link(root / 'launch.py', payload.name)
                    base = self.base(root)
                    (payload if related else root / 'note.txt').write_text(
                        self.SAFE+'# authored change\n' if related else 'unrelated data\n', encoding='utf-8')
                    if staged:
                        check.git(root, 'add', '-A')
                    code, output = self.receive(root, base)
                    self.assertEqual(code, 0, output)
                    if not related:
                        self.assertIn('0 candidates inspected', output)

    def test_deletion_only_ranges_keep_unrelated_and_direct_source_deletions_excluded(self):
        for shape in ('unrelated', 'source', 'unchanged'):
            for staged in (False, True):
                with self.subTest(shape=shape, staged=staged), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    check.git(root, 'init', '--quiet')
                    check.git(root, 'config', 'core.symlinks', 'true')
                    (root / 'payload.txt').write_text(self.UNSAFE, encoding='utf-8')
                    (root / 'note.txt').write_text('unrelated data\n', encoding='utf-8')
                    self.link(root / 'launch.py', 'payload.txt')
                    base = self.base(root)
                    if shape != 'unchanged':
                        (root / ('note.txt' if shape == 'unrelated' else 'launch.py')).unlink()
                    if staged:
                        check.git(root, 'add', '-A')
                    self.assertEqual(check.git(root, 'diff', '--name-only', '--diff-filter=ACMRT',
                                               base, '--'), b'')
                    self.assertEqual(check.git(root, 'ls-files', '--others', '--exclude-standard', '-z'), b'')
                    code, output = self.receive(root, base)
                    self.assertEqual(code, 0, output)
                    self.assertIn('0 candidates inspected', output)


class MainPushTreeTests(unittest.TestCase):
    def test_main_rewinds_and_divergent_updates_compare_the_previous_tree(self):
        safe = 'import subprocess\nsubprocess.run(["git"],creationflags=0x08000000)\n'
        unsafe = 'import subprocess\nsubprocess.run(["git"])\n'
        for shape in ('rewind', 'divergent'):
            for selected, expected in ((unsafe, 1), (safe, 0)):
                with self.subTest(shape=shape, expected=expected), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    check.git(root, 'init', '--quiet')
                    source = root / 'launch.py'

                    def commit(text, parent=None):
                        source.write_text(text, encoding='utf-8')
                        check.git(root, 'add', '.')
                        tree = check.git(root, 'write-tree').decode().strip()
                        args = ['-c', 'user.name=Authored fixture', '-c',
                                'user.email=fixture.invalid', 'commit-tree', tree,
                                '-m', 'Authored source range']
                        if parent:
                            args += ['-p', parent]
                        return check.git(root, *args).decode().strip()

                    base = commit(selected)
                    before = commit(safe, base)
                    if shape == 'divergent':
                        (root / 'note.txt').write_text('authored sibling update\n', encoding='utf-8')
                        received = commit(selected, base)
                    else:
                        received = base
                    check.git(root, 'update-ref', 'HEAD', received)
                    check.git(root, 'reset', '--hard', received)
                    check.git(root, 'update-ref', 'refs/remotes/origin/main', received)
                    self.assertEqual(check.git(root, 'merge-base', before, 'HEAD').decode().strip(), base)
                    if selected == unsafe:
                        self.assertEqual(check.git(root, 'diff', '--name-only', before, '--', 'launch.py'),
                                         b'launch.py\n')
                    payload = root / 'event.json'
                    payload.write_text(json.dumps({'before': before, 'forced': True}), encoding='utf-8')
                    environment = dict(GITHUB_EVENT_NAME='push', GITHUB_EVENT_PATH=str(payload),
                                       GITHUB_REF='refs/heads/main')
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        code = event.main(['--root', str(root)], environment)
                    self.assertEqual(code, expected, output.getvalue())
                    if expected:
                        self.assertIn('launch.py:2: subprocess.run', output.getvalue())


class ReviewedSourceReceiving(unittest.TestCase):
    def constructor(self, literal):
        return 'fn launch() { Command::new(' + literal + ').creation_flags(0x08000000).spawn(); }'

    def native(self, application, command, api='CreateProcessW'):
        return ('fn launch() { unsafe { ' + api + '(' + application + ', ' + command +
                ', None, None, false, 0x08000000, None, None, si, pi); } }')

    def receive_reviewed(self, source, path='launch.rs'):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check.git(root, 'init', '--quiet')
            base = check.git(root, 'hash-object', '-w', '-t', 'tree', '--stdin').decode().strip()
            (root / path).write_text(source, encoding='utf-8')
            sites = check.inspect(path, source)
            self.assertTrue(sites)
            reviews = [dict(path=path, line=site.line, kind=site.kind, sha256=check.digest(source),
                            reason='Authored executor sets the no-window creation flag.',
                            evidence=[dict(path=path, sha256=check.digest(source))]) for site in sites]
            (root / 'tools').mkdir()
            (root / 'tools' / 'process_start_reviews.json').write_text(json.dumps(reviews), encoding='utf-8')
            check.git(root, 'add', '.')
            payload = root / '.git' / 'event.json'
            payload.write_text(json.dumps({'before': base}), encoding='utf-8')
            environment = dict(GITHUB_EVENT_NAME='push', GITHUB_EVENT_PATH=str(payload),
                               GITHUB_REF='refs/heads/main')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = event.main(['--root', str(root)], environment)
            return code, output.getvalue(), sites


class RustLiteralReceivingTests(ReviewedSourceReceiving):
    def test_rust_unicode_and_continuation_selectors_cannot_be_reviewed_away(self):
        sources = [self.constructor(literal) for literal in (
            r'"\u{70}ython3.13"', r'"p\u{0079}thonw.exe"', r'"\u{7_0}y.exe"',
            '"pyt\\\n \thon3.13"', '"pyt\\\n\n \thonw.exe"')]
        sources += [self.native(r'w!("\u{70}ython3.13")', 'None'),
                    self.native('None', r'w!("\"\u{70}ython3.13\" -V")'),
                    self.native('None', 'b"pyt\\\n \thonw.exe\\0"', 'CreateProcessA')]
        for source in sources:
            with self.subTest(source=source):
                code, output, sites = self.receive_reviewed(source)
                self.assertEqual(code, 1, 'exact review waived a bare Rust selector: ' + output)
                self.assertTrue(any(site.interpreter for site in sites))
                self.assertIn('bare Python selector', output)

    def test_rust_raw_escaped_backslashes_and_explicit_programs_keep_their_values(self):
        sources = [self.constructor(literal) for literal in (
            r'r#"\u{70}ython3.13"#', r'"\\u{70}ython3.13"', r'"\u{5C}u{70}ython3.13"',
            r'"configured/\u{70}ython3.13"', r'"\u{70}ython-helper.exe"',
            'r#"py\\\n \tthon3.13"#')]
        sources += [self.native('w!("worker.exe")', r'w!("\u{70}ython3.13 -V")'),
                    self.native(r'cr#"\u{70}ython3.13"#.as_ptr()', 'None', 'CreateProcessA')]
        for source in sources:
            with self.subTest(source=source):
                code, output, sites = self.receive_reviewed(source)
                self.assertEqual(code, 0, output)
                self.assertFalse(any(site.interpreter for site in sites))

    def test_rust_existing_hex_raw_and_short_continuation_guards_remain_non_exemptible(self):
        sources = [self.constructor(r'"\x70ython.exe"'), self.constructor('r"python3.13"'),
                   self.native('None', r'b"\x70ythonw.exe\0"', 'CreateProcessA'),
                   self.constructor('"py\\\n \tthon3.13"'),
                   self.native('None', 'b"py\\\n \tthonw.exe\\0"', 'CreateProcessA'),
                   self.native('cr"python3.13".as_ptr()', 'None', 'CreateProcessA')]
        for source in sources:
            with self.subTest(source=source):
                code, output, sites = self.receive_reviewed(source)
                self.assertEqual(code, 1, output)
                self.assertTrue(any(site.interpreter for site in sites))


class WindowedLauncherReceivingTests(ReviewedSourceReceiving):
    def test_windowed_launcher_selectors_cannot_be_reviewed_away(self):
        cases = (
            ('launch.pyw', 'import subprocess\nsubprocess.run(["pyw", "authored.py"], creationflags=0x08000000)'),
            ('launch.PYW', 'import subprocess\nsubprocess.Popen(b\'"PYW.EXE" -3 authored.py\', creationflags=0x08000000)'),
            ('launch.py', 'import sys, subprocess\nsubprocess.run([sys.executable, "authored.py"], executable="pyw.exe", creationflags=0x08000000)'),
            ('launch.py', 'import asyncio\nasync def start():\n    await asyncio.create_subprocess_exec(program="PyW.ExE", creationflags=0x08000000)'),
            ('launch.py', 'import ctypes\nctypes.windll.kernel32.CreateProcessW("pyw.exe", None, None, None, False, 0x08000000, None, None, si, pi)'),
            ('launch.rs', self.constructor('"pyw"')),
            ('launch.rs', self.native('None', r'w!("\"PYW.EXE\" -3 authored.py")')),
            ('launch.rs', self.native(r'b"pyw.exe\0"', 'None', 'CreateProcessA')),
        )
        for path, source in cases:
            with self.subTest(path=path, source=source):
                code, output, sites = self.receive_reviewed(source, path)
                self.assertEqual(code, 1, 'exact review waived a windowed Python launcher: ' + output)
                self.assertTrue(any(site.interpreter for site in sites))
                self.assertIn('bare Python selector', output)

    def test_explicit_images_neighbor_names_and_native_precedence_remain_accepted(self):
        cases = (
            ('launch.pyw', 'import sys, subprocess\nsubprocess.run([sys.executable, "authored.py"], creationflags=0x08000000)'),
            ('launch.PYW', 'import subprocess\nsubprocess.run(["./configured/pyw.exe", "authored.py"], creationflags=0x08000000)'),
            ('launch.py', 'import subprocess\nsubprocess.run(["pywriter.exe"], creationflags=0x08000000)'),
            ('launch.py', 'import subprocess\nsubprocess.run(["pyw3.exe"], creationflags=0x08000000)'),
            ('launch.rs', self.constructor('"./configured/pyw.exe"')),
            ('launch.rs', self.constructor('"pywriter.exe"')),
            ('launch.py', 'import ctypes\nctypes.windll.kernel32.CreateProcessW("./configured/worker.exe", "pyw.exe -3 authored.py", None, None, False, 0x08000000, None, None, si, pi)'),
            ('launch.rs', self.native('w!("./configured/worker.exe")', 'w!("pyw.exe -3 authored.py")')),
        )
        for path, source in cases:
            with self.subTest(path=path, source=source):
                code, output, sites = self.receive_reviewed(source, path)
                self.assertEqual(code, 0, output)
                self.assertFalse(any(site.interpreter for site in sites))

class WildcardBindingReceivingTests(unittest.TestCase):
    def cases(self):
        flag_export = '__all__=["flags"]\nflags=0\n'
        module_export = ('import subprocess as _sp\nfrom types import SimpleNamespace as _Namespace\n'
                         '__all__=["sp"]\nsp=_Namespace(run=_sp.run, CREATE_NO_WINDOW=0)\n')
        return (
            ('module', 'import subprocess as sp\nfrom authored_bindings import *', module_export,
             'sp.run(["authored-command"], creationflags=sp.CREATE_NO_WINDOW)',
             'sp.CREATE_NO_WINDOW', 'sp.run'),
            ('imported', 'import subprocess\nfrom subprocess import CREATE_NO_WINDOW as flags\nfrom authored_bindings import *', flag_export,
             'subprocess.run(["authored-command"], creationflags=flags)', 'flags', 'subprocess.run'),
            ('cached', 'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\nfrom authored_bindings import *', flag_export,
             'subprocess.run(["authored-command"], creationflags=flags)', 'flags', 'subprocess.run'),
            ('constant', 'import subprocess\nflags=0x08000000\nfrom authored_bindings import *', flag_export,
             'subprocess.run(["authored-command"], creationflags=flags)', 'flags', 'subprocess.run'),
            ('os', 'import os, subprocess\nfrom authored_bindings import *',
             'from types import SimpleNamespace as _Namespace\n__all__=["os"]\nos=_Namespace(name="posix")\n',
             'subprocess.run(["authored-command"], creationflags=0x08000000 if os.name == "nt" else 0)',
             '0x08000000 if os.name == "nt" else 0', 'subprocess.run'),
            ('sys', 'import sys, subprocess\nfrom authored_bindings import *',
             'from types import SimpleNamespace as _Namespace\n__all__=["sys"]\nsys=_Namespace(platform="linux")\n',
             'subprocess.run(["authored-command"], creationflags=0x08000000 if sys.platform == "win32" else 0)',
             '0x08000000 if sys.platform == "win32" else 0', 'subprocess.run'),
            ('dictionary', 'import subprocess\nfrom subprocess import CREATE_NO_WINDOW as flags\nfrom authored_bindings import *', flag_export,
             'subprocess.run(["authored-command"], **{"creationflags": flags})', 'flags', 'subprocess.run'),
            ('partial', 'import functools, subprocess\nfrom subprocess import CREATE_NO_WINDOW as flags\nfrom authored_bindings import *\n'
                        'launch=functools.partial(subprocess.run, creationflags=flags)', flag_export,
             'launch(["authored-command"])', 'launch.keywords["creationflags"]', 'launch.func'),
        )

    def receive(self, prefix, exports, call, reviewed=False):
        source = prefix + '\n' + call + '\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check.git(root, 'init', '--quiet')
            base = check.git(root, 'hash-object', '-w', '-t', 'tree', '--stdin').decode().strip()
            (root / 'authored_bindings.py').write_text(exports, encoding='utf-8')
            (root / 'launch.py').write_text(source, encoding='utf-8')
            sites = check.python_sites(source)
            self.assertTrue(sites)
            if reviewed:
                reviews = [dict(path='launch.py', line=site.line, kind=site.kind, sha256=check.digest(source),
                                reason='The wildcard module exports no names; the call supplies a literal no-window flag.',
                                evidence=[dict(path='launch.py', sha256=check.digest(source)),
                                          dict(path='authored_bindings.py', sha256=check.digest(exports))]) for site in sites]
                (root / 'tools').mkdir()
                (root / 'tools' / 'process_start_reviews.json').write_text(json.dumps(reviews), encoding='utf-8')
            check.git(root, 'add', '.')
            payload = root / '.git' / 'event.json'
            payload.write_text(json.dumps({'before': base}), encoding='utf-8')
            environment = dict(GITHUB_EVENT_NAME='push', GITHUB_EVENT_PATH=str(payload), GITHUB_REF='refs/heads/main')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = event.main(['--root', str(root)], environment)
            return code, output.getvalue()

    def test_wildcard_rebindings_refuse_automatic_windowless_proof(self):
        for name, prefix, exports, call, _, _ in self.cases():
            with self.subTest(form=name):
                code, output = self.receive(prefix, exports, call)
                self.assertEqual(code, 1, 'wildcard replacement retained stale flag proof: ' + output)
                self.assertIn('launch.py:', output)
                self.assertIn('review', output)

    def test_stable_bindings_and_existing_lookup_guards_remain_unchanged(self):
        stable = (
            ('import subprocess as sp', 'sp.run(["authored-command"], creationflags=sp.CREATE_NO_WINDOW)'),
            ('import subprocess\nfrom subprocess import CREATE_NO_WINDOW as flags', 'subprocess.run(["authored-command"], creationflags=flags)'),
            ('import subprocess\nflags=subprocess.CREATE_NO_WINDOW', 'subprocess.run(["authored-command"], creationflags=flags)'),
            ('import subprocess\nflags=0x08000000', 'subprocess.run(["authored-command"], creationflags=flags)'),
            ('import os, subprocess', 'subprocess.run(["authored-command"], creationflags=0x08000000 if os.name == "nt" else 0)'),
            ('import functools, subprocess\nlaunch=functools.partial(subprocess.run, creationflags=0x08000000)', 'launch(["authored-command"])'),
        )
        for prefix, call in stable:
            with self.subTest(prefix=prefix, call=call):
                code, output = self.receive(prefix, '__all__=[]\n', call)
                self.assertEqual(code, 0, output)
        _, prefix, exports, _, _, _ = self.cases()[0]
        for getter in ('getattr', 'lookup'):
            with self.subTest(getter=getter):
                code, output = self.receive('from builtins import getattr as lookup\n' + prefix, exports,
                                            'sp.run(["authored-command"], creationflags=' + getter + '(sp, "CREATE_NO_WINDOW"))')
                self.assertEqual(code, 1, output)

    def test_exact_review_can_cover_literal_flags_after_an_opaque_wildcard(self):
        prefix = 'import subprocess\nfrom authored_bindings import *'
        call = 'subprocess.run(["authored-command"], creationflags=0x08000000)'
        code, output = self.receive(prefix, '__all__=[]\n', call)
        self.assertEqual(code, 1, output)
        self.assertIn('wildcard', output)
        code, output = self.receive(prefix, '__all__=[]\n', call, reviewed=True)
        self.assertEqual(code, 0, output)


class EvidenceDependencyReceivingTests(unittest.TestCase):
    SOURCE = ('import subprocess\nfrom flags import options\n'
              'subprocess.run(["authored-command"], **options)\n')
    FLAGS = 'options = {"creationflags": 0x08000000}\n'

    @contextlib.contextmanager
    def fixture(self, shard):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check.git(root, 'init', '--quiet')
            (root / 'launch.py').write_text(self.SOURCE, encoding='utf-8')
            (root / 'flags.py').write_text(self.FLAGS, encoding='utf-8')
            (root / 'flags_test.py').write_text(
                'from flags import options\ndef test_flags():\n'
                ' assert options["creationflags"] & 0x08000000\n', encoding='utf-8')
            site, = check.python_sites(self.SOURCE)
            review = dict(path='launch.py', line=site.line, kind=site.kind,
                          sha256=check.digest(self.SOURCE),
                          reason='The executor supplies the flags.py dictionary; its regression asserts NO_WINDOW.',
                          evidence=[dict(path=path, sha256=check.digest((root / path).read_text(encoding='utf-8')))
                                    for path in ('launch.py', 'flags.py', 'flags_test.py')])
            relative = 'tools/process_start_reviews/delegated.json' if shard else 'tools/process_start_reviews.json'
            record = root / relative
            record.parent.mkdir(parents=True)
            record.write_text(json.dumps([review]), encoding='utf-8')
            check.git(root, 'add', '.')
            base = check.git(root, 'write-tree').decode().strip()
            self.assertTrue(check.review_covers(root, 'launch.py', self.SOURCE, site, [review]))
            yield root, base, record, review, site

    def receive(self, root, base):
        payload = root / '.git' / 'event.json'
        payload.write_text(json.dumps({'before': base}), encoding='utf-8')
        environment = dict(GITHUB_EVENT_NAME='push', GITHUB_EVENT_PATH=str(payload), GITHUB_REF='refs/heads/main')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = event.main(['--root', str(root)], environment)
        return code, output.getvalue()

    def test_evidence_edits_and_deletions_reinspect_unchanged_delegated_starts(self):
        for shard in (False, True):
            for staged in (False, True):
                for mutation in ('edit', 'delete'):
                    with self.subTest(shard=shard, staged=staged, mutation=mutation), self.fixture(shard) as fixture:
                        root, base, _, review, site = fixture
                        if mutation == 'edit':
                            (root / 'flags.py').write_text('options = {"creationflags": 0}\n', encoding='utf-8')
                        else:
                            (root / 'flags.py').unlink()
                        if staged:
                            check.git(root, 'add', '-A')
                        self.assertEqual(check.git(root, 'diff', '--name-only', base, '--', 'launch.py'), b'')
                        # The digest guard already works when the site is visited.
                        self.assertFalse(check.review_covers(root, 'launch.py', self.SOURCE, site, [review]))
                        with contextlib.redirect_stdout(io.StringIO()):
                            self.assertTrue(check.main(['--root', str(root), '--all']))
                        code, output = self.receive(root, base)
                        self.assertEqual(code, 1, 'stale executor evidence escaped receiving: ' + output)
                        self.assertIn('launch.py:', output)

    def test_valid_refreshed_and_alternative_reviews_preserve_receiving(self):
        for shard in (False, True):
            for mode in ('unchanged', 'unrelated', 'refreshed', 'alternative'):
                with self.subTest(shard=shard, mode=mode), self.fixture(shard) as fixture:
                    root, base, record, review, _ = fixture
                    if mode == 'unrelated':
                        (root / 'note.txt').write_text('Authored unrelated change.\n', encoding='utf-8')
                    elif mode in ('refreshed', 'alternative'):
                        # Still safe; changing even a comment invalidates the old exact digest.
                        (root / 'flags.py').write_text(self.FLAGS + '# reviewed change\n', encoding='utf-8')
                        refreshed = {**review, 'evidence': [
                            {**item, 'sha256': check.digest((root / item['path']).read_text(encoding='utf-8'))}
                            for item in review['evidence']]}
                        record.write_text(json.dumps([review, refreshed] if mode == 'alternative' else [refreshed]),
                                          encoding='utf-8')
                    code, output = self.receive(root, base)
                    self.assertEqual(code, 0, output)
                    if mode in ('unchanged', 'unrelated'):
                        self.assertIn('0 candidates inspected', output)

    def test_deleting_the_source_and_its_evidence_keeps_deletion_exclusion(self):
        for shard in (False, True):
            for staged in (False, True):
                with self.subTest(shard=shard, staged=staged), self.fixture(shard) as fixture:
                    root, base, _, _, _ = fixture
                    (root / 'launch.py').unlink()
                    (root / 'flags.py').unlink()
                    if staged:
                        check.git(root, 'add', '-A')
                    code, output = self.receive(root, base)
                    self.assertEqual(code, 0, output)
                    self.assertIn('0 candidates inspected', output)

    def test_review_removal_and_edits_reinspect_unchanged_delegated_starts(self):
        for shard in (False, True):
            for staged in (False, True):
                for mutation in ('delete', 'empty', 'reason', 'source', 'evidence', 'rename'):
                    with self.subTest(shard=shard, staged=staged, mutation=mutation), self.fixture(shard) as fixture:
                        root, base, record, review, site = fixture
                        if mutation == 'delete':
                            record.unlink()
                        elif mutation == 'rename':
                            record.rename(record.with_suffix('.txt'))
                        else:
                            changed = {**review}
                            if mutation == 'reason':
                                changed['reason'] = ''
                            elif mutation == 'source':
                                changed['sha256'] = '0' * 64
                            elif mutation == 'evidence':
                                changed['evidence'] = []
                            record.write_text(json.dumps([] if mutation == 'empty' else [changed]), encoding='utf-8')
                        if staged:
                            check.git(root, 'add', '-A')
                        self.assertEqual(check.git(root, 'diff', '--name-only', base, '--', 'launch.py', 'flags.py'), b'')
                        # Exact review rejection is already correct when the site is visited.
                        self.assertFalse(check.review_covers(root, 'launch.py', self.SOURCE, site,
                                                            check.load_reviews(root)))
                        with contextlib.redirect_stdout(io.StringIO()):
                            self.assertTrue(check.main(['--root', str(root), '--all']))
                        code, output = self.receive(root, base)
                        self.assertEqual(code, 1, 'removed executor review escaped receiving: ' + output)
                        self.assertIn('launch.py:', output)

    def test_review_changes_preserve_alternatives_and_source_deletions(self):
        for shard in (False, True):
            for staged in (False, True):
                for mutation in ('alternative', 'replace', 'delete-source', 'unrelated'):
                    with self.subTest(shard=shard, staged=staged, mutation=mutation), self.fixture(shard) as fixture:
                        root, base, record, review, _ = fixture
                        if mutation == 'alternative':
                            alternative = root / 'tools/process_start_reviews/alternative.json'
                            alternative.parent.mkdir(parents=True, exist_ok=True)
                            alternative.write_text(json.dumps([review]), encoding='utf-8')
                            check.git(root, 'add', '.')
                            base = check.git(root, 'write-tree').decode().strip()
                            record.unlink()
                        elif mutation == 'replace':
                            record.write_text(json.dumps([{**review, 'reason': 'Renewed exact executor review.'}]),
                                              encoding='utf-8')
                        elif mutation == 'delete-source':
                            record.unlink()
                            (root / 'launch.py').unlink()
                        else:
                            (root / 'note.txt').write_text('Authored unrelated change.\n', encoding='utf-8')
                        if staged:
                            check.git(root, 'add', '-A')
                        code, output = self.receive(root, base)
                        self.assertEqual(code, 0, output)
                        if mutation in ('delete-source', 'unrelated'):
                            self.assertIn('0 candidates inspected', output)


class LinkedReviewReceivingTests(unittest.TestCase):
    SOURCE = EvidenceDependencyReceivingTests.SOURCE
    FLAGS = EvidenceDependencyReceivingTests.FLAGS
    fixture = EvidenceDependencyReceivingTests.fixture
    receive = EvidenceDependencyReceivingTests.receive

    def link(self, path, target, directory=False):
        try:
            path.symlink_to(target, target_is_directory=directory)
        except OSError as error:
            if getattr(error, 'winerror', None) == 1314:
                self.skipTest('symlink creation requires Windows developer mode or privilege')
            raise

    @contextlib.contextmanager
    def linked_fixture(self, form):
        with self.fixture(form != 'legacy-file') as fixture:
            root, _, record, review, site = fixture
            check.git(root, 'config', 'core.symlinks', 'true')
            data = root / 'review-data'
            data.mkdir()
            directory = form == 'directory'
            actual = data / 'original' / record.name if directory else data / 'original.json'
            actual.parent.mkdir(exist_ok=True)
            actual.write_bytes(record.read_bytes())
            record.unlink()
            alias = record.parent if directory else record
            if directory:
                alias.rmdir()
            bridge = data / ('current' if directory else 'current.json')
            self.link(bridge, Path('original' if directory else 'original.json'), directory)
            prefix = Path(*(['..'] * len(alias.parent.relative_to(root).parts)))
            self.link(alias, prefix / 'review-data' / bridge.name, directory)
            check.git(root, 'add', '-A')
            base = check.git(root, 'write-tree').decode().strip()
            self.assertTrue(check.git(root, 'ls-files', '--stage', '-z', '--',
                                      alias.relative_to(root).as_posix()).startswith(b'120000 '))
            self.assertEqual(json.loads(record.read_text(encoding='utf-8')), [review])
            self.assertTrue(check.review_covers(root, 'launch.py', self.SOURCE, site, check.load_reviews(root)))
            yield root, base, actual, bridge, alias, prefix, review, site

    def test_linked_review_target_changes_reinspect_unchanged_launchers(self):
        for form in ('legacy-file', 'shard-file', 'directory'):
            for staged in (False, True):
                for mutation in ('empty', 'delete', 'bridge'):
                    with self.subTest(form=form, staged=staged, mutation=mutation), self.linked_fixture(form) as fixture:
                        root, base, actual, bridge, alias, _, _, site = fixture
                        if mutation == 'empty':
                            actual.write_text('[]', encoding='utf-8')
                        elif mutation == 'delete':
                            actual.unlink()
                        else:
                            directory = form == 'directory'
                            empty = bridge.parent / ('empty' if directory else 'empty.json')
                            if directory:
                                empty.mkdir()
                            else:
                                empty.write_text('[]', encoding='utf-8')
                            bridge.unlink()
                            self.link(bridge, Path(empty.name), directory)
                        if staged:
                            check.git(root, 'add', '-A')
                        self.assertEqual(check.git(root, 'diff', '--name-only', base, '--',
                                                   'launch.py', alias.relative_to(root).as_posix()), b'')
                        self.assertFalse(check.review_covers(root, 'launch.py', self.SOURCE, site, check.load_reviews(root)))
                        with contextlib.redirect_stdout(io.StringIO()):
                            self.assertTrue(check.main(['--root', str(root), '--all']))
                        code, output = self.receive(root, base)
                        self.assertEqual(code, 1, 'linked review change escaped receiving: ' + output)
                        self.assertIn('launch.py:', output)

    def test_valid_link_retargets_and_deletion_scope_remain_supported(self):
        for form in ('legacy-file', 'shard-file', 'directory'):
            for staged in (False, True):
                for mutation in ('alternative', 'delete-source', 'unrelated'):
                    with self.subTest(form=form, staged=staged, mutation=mutation), self.linked_fixture(form) as fixture:
                        root, base, actual, _, alias, prefix, review, _ = fixture
                        if mutation == 'alternative':
                            directory = form == 'directory'
                            alternate = root / 'review-data' / ('alternate' if directory else 'alternate.json')
                            record = alternate / actual.name if directory else alternate
                            record.parent.mkdir(exist_ok=True)
                            record.write_text(json.dumps([review]), encoding='utf-8')
                            alias.unlink()
                            self.link(alias, prefix / 'review-data' / alternate.name, directory)
                        elif mutation == 'delete-source':
                            (root / 'launch.py').unlink()
                            actual.unlink()
                        else:
                            (root / 'note.txt').write_text('Authored unrelated edit.\n', encoding='utf-8')
                        if staged:
                            check.git(root, 'add', '-A')
                        code, output = self.receive(root, base)
                        self.assertEqual(code, 0, 'valid linked review refused: ' + output)
                        if mutation != 'alternative':
                            self.assertIn('0 candidates inspected', output)


    def test_unreconstructable_previous_review_links_refuse_inspection(self):
        for name, target, diagnostic in (
                ('cycle', Path('process_start_reviews.json'), '40 hops'),
                ('escape', Path('..') / '..' / 'outside-review.json', 'escapes the Git tree'),
                ('untracked', Path('..') / 'untracked-review.json', 'not tracked')):
            with self.subTest(name=name), self.fixture(False) as fixture:
                root, _, record, review, site = fixture
                record.unlink()
                self.link(record, target)
                check.git(root, 'add', '-A')
                base = check.git(root, 'write-tree').decode().strip()
                # Current proof is valid; refusal must come from old Git inputs.
                record.unlink()
                record.write_text(json.dumps([review]), encoding='utf-8')
                self.assertTrue(check.review_covers(root, 'launch.py', self.SOURCE, site, check.load_reviews(root)))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertFalse(check.main(['--root', str(root), '--all']))
                code, output = self.receive(root, base)
                self.assertEqual(code, 1, output)
                self.assertIn('cannot inspect previous review inventory:', output)
                self.assertIn(diagnostic, output)


    def test_native_review_namespace_spelling_is_preserved(self):
        if Path('tools') != Path('TOOLS'):
            self.skipTest('this control requires native case-insensitive path spelling')
        with self.fixture(False) as fixture:
            root, _, record, _, _ = fixture
            contents = record.read_bytes()
            record.unlink()
            record.parent.rmdir()
            check.git(root, 'update-index', '--force-remove', '--', 'tools/process_start_reviews.json')
            namespace = root / 'TOOLS'
            namespace.mkdir()
            record = namespace / 'PROCESS_START_REVIEWS.JSON'
            record.write_bytes(contents)
            check.git(root, 'add', '-A')
            base = check.git(root, 'write-tree').decode().strip()
            self.assertIn(b'TOOLS/PROCESS_START_REVIEWS.JSON\0', check.git(root, 'ls-tree', '-r', '-z', '--name-only', base))
            self.assertEqual(check.load_reviews(root), json.loads(contents))
            record.write_text('[]', encoding='utf-8')
            code, output = self.receive(root, base)
            self.assertEqual(code, 1, output)
            self.assertIn('launch.py:', output)


if __name__ == '__main__':
    unittest.main(verbosity=2)

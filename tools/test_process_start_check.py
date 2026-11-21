"""Authored controls for the inventory; launch fixtures are never executed."""
import importlib.util
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('process_start_check', Path(__file__).with_name('process_start_check.py'))
check = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = check
spec.loader.exec_module(check)


class SelectedSourceRaceTests(unittest.TestCase):
    def test_selected_source_disappearance_cannot_report_success(self):
        for all_sources in (False, True):
            for replacement in ('missing', 'directory'):
                with self.subTest(all_sources=all_sources, replacement=replacement), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    source = root / 'launch.py'
                    source.write_text('import subprocess\nsubprocess.run(["git"])\n')

                    def inventory(_root, *args):
                        # Only source selection triggers this race. Auxiliary
                        # link/review diffs must not mutate the fixture again.
                        selected = (args == ('ls-files', '-z') if all_sources
                                    else args[0] == 'diff' and
                                    any(arg.startswith('--diff-filter=') for arg in args))
                        if selected:
                            source.unlink()
                            if replacement == 'directory':
                                source.mkdir()
                            return b'launch.py\0'
                        if args == ('ls-files', '-z'):
                            return b'launch.py\0'
                        return {('cat-file', '-t', 'main'): b'commit\n',
                                ('merge-base', 'main', 'HEAD'): b'common\n'}.get(args, b'')

                    output = io.StringIO()
                    selected = ['--all'] if all_sources else ['--base', 'main']
                    with patch.object(check, 'git', side_effect=inventory), contextlib.redirect_stdout(output):
                        failed = check.main(['--root', str(root), *selected])
                    self.assertTrue(failed, 'unavailable selected source reported success: '+output.getvalue())
                    self.assertIn('launch.py: cannot inspect source:', output.getvalue())

    def test_selected_source_read_race_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'launch.py'
            source.write_text('import subprocess\nsubprocess.run(["git"])\n')
            read_text = Path.read_text

            def raced_read(path, *args, **kwargs):
                if path == source:
                    source.unlink()
                return read_text(path, *args, **kwargs)

            output = io.StringIO()
            with patch.object(check, 'git', return_value=b'launch.py\0'), patch.object(Path, 'read_text', new=raced_read), contextlib.redirect_stdout(output):
                self.assertTrue(check.main(['--root', str(root), '--all']))
            self.assertIn('launch.py: cannot inspect source:', output.getvalue())
            self.assertIn('1 unreviewed', output.getvalue())

    def test_deleted_sources_excluded_by_git_are_not_missing_selections(self):
        with tempfile.TemporaryDirectory() as directory:
            def inventory(_root, *args):
                return {('ls-files', '-z'): b'deleted.py\0',
                        ('cat-file', '-t', 'main'): b'commit\n',
                        ('merge-base', 'main', 'HEAD'): b'common\n'}.get(args, b'')

            with patch.object(check, 'git', side_effect=inventory), contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(check.main(['--root', directory, '--base', 'main']))


class ProcessStartTests(unittest.TestCase):
    def bad(self, source):
        return [site for site in check.python_sites(source) if site.problem]

    def test_mutated_launch_containers_cannot_keep_automatic_proof(self):
        cases = [
            "import functools, subprocess\nstart=functools.partial(subprocess.run, ['git'], creationflags=0x08000000)\nstart.keywords['creationflags']=0\nstart()",
            "import subprocess\nargv=['git']\nargv[0]='python3.13'\nsubprocess.run(argv, creationflags=0x08000000)",
            "import functools, subprocess\nstart=functools.partial(subprocess.run, ['git'], creationflags=0x08000000)\nkeywords=start.keywords\nkeywords['creationflags']=0\nstart()",
            "import subprocess\nargv=['git']\nalias=argv\nalias[0]='python3.13'\nsubprocess.run(argv, creationflags=0x08000000)",
            "import functools, subprocess\nstart=functools.partial(subprocess.run, ['git'], creationflags=0x08000000)\nstart.keywords.update(creationflags=0)\nstart()",
            "import subprocess\nargv=['git']\nargv.__setitem__(0, 'python3.13')\nsubprocess.run(argv, creationflags=0x08000000)",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertTrue(self.bad(source))
        self.assertFalse(self.bad("import subprocess\nargv=['git']\nother=['x']\nother[0]='python3.13'\nsubprocess.run(argv, creationflags=0x08000000)"))
        self.assertFalse(self.bad("import subprocess\nargs=[]\nargs.append('--version')\nsubprocess.run(['git', *args], creationflags=0x08000000)"))
        sites = self.bad("import functools, subprocess\nstart=functools.partial(subprocess.run, ['git'], creationflags=0x08000008)\nstart.keywords.update(creationflags=0)\nstart()")
        self.assertIn('defeats windowless launch', sites[0].problem)

    def test_mutated_environment_keeps_the_same_direct_and_partial_launch_site(self):
        setup = ("import subprocess\nfrom functools import partial as bind\n"
                 "argv = ['git']\nenv = {}\nenv['VALUE'] = 'python3.13'\n")
        args = "argv, env=env, creationflags=0x08000000"
        calls = [
            f"subprocess.run({args})",
            f"start = bind(subprocess.run, {args})\nstart()",
            f"bind(subprocess.run, {args})()",
            "inner = bind(*(subprocess.run, argv), env=env)\n"
            "start = bind(inner, creationflags=0x08000000)\nstart()",
            f"start = bind(subprocess.run, {args}) if choice else bind(subprocess.run, {args})\nstart()",
        ]
        for call in calls:
            with self.subTest(call=call):
                source = setup + call
                self.assertEqual(check.python_sites(source),
                                 [check.Site(len(source.splitlines()), 'subprocess.run', None)])

    def test_mutated_partial_inputs_follow_effective_arguments(self):
        setup = ("import subprocess\nfrom functools import partial\nfrom types import SimpleNamespace\n"
                 "argv = ['git']\nargv[0] = 'python.exe'\n"
                 "options = SimpleNamespace()\noptions.image = 'git'\noptions.flags = 0x08000000\n"
                 "options.__dict__.update(image='python.exe', flags=0)\n"
                 "start = partial(subprocess.run, args=argv, executable=options.image, "
                 "creationflags=options.flags)\n")
        safe = "args=['git'], executable='git', creationflags=0x08000000"
        for call, reason in [
            (f"start({safe})", None),
            ("start(executable='git', creationflags=0x08000000)", 'mutable process input'),
            ("start(args=['git'], creationflags=0x08000000)", 'mutable process input'),
            ("start(args=['git'], executable='git')", 'mutable process input'),
            ("quiet = partial(start, creationflags=0x08000000)\nalias = quiet\n"
             "kw = alias.keywords\nkw.update(creationflags=0)\nquiet(args=['git'], executable='git')",
             'mutable process input'),
        ]:
            with self.subTest(call=call):
                source = setup + call
                site, = check.python_sites(source)
                self.assertEqual((site.line, site.kind), (len(source.splitlines()), 'subprocess.run'))
                if reason is None:
                    self.assertIsNone(site.problem)
                else:
                    self.assertIn(reason, site.problem)

    def test_partial_checks_positional_executable_and_contributing_command_inputs(self):
        preamble = "import subprocess\nfrom functools import partial\n"
        cases = [
            ("options = {'image': 'authored-a.exe'}\n"
             "options['image'] = 'authored-b.exe'\n"
             "start = partial(subprocess.Popen, ['authored-a.exe'], -1, options['image'], "
             "creationflags=0x08000000)\nstart()", True),
            ("prefix = []\nargs = ['authored-a.exe']\nargs[0] = 'authored-b.exe'\n"
             "start = partial(subprocess.run, prefix + args, creationflags=0x08000000)\nstart()", True),
            ("prefix = ['authored-a.exe']\nargs = ['--one']\nargs[0] = '--two'\n"
             "start = partial(subprocess.run, prefix + args, creationflags=0x08000000)\nstart()", False),
            ("parts = {'end': 'a.exe'}\nparts['end'] = 'b.exe'\n"
             "start = partial(subprocess.run, ['authored-a.exe'], "
             "executable='authored-' + parts['end'], creationflags=0x08000000)\nstart()", True),
        ]
        for body, changed in cases:
            with self.subTest(body=body):
                site, = check.python_sites(preamble + body)
                if changed:
                    self.assertIn('mutable process input', site.problem)
                else:
                    self.assertIsNone(site.problem)

    def test_nested_conditional_partial_keeps_effective_arguments_separate(self):
        preamble = ("import subprocess\nfrom functools import partial\n"
                    "env = {}\nenv['LANG'] = 'en'\n")
        body = ("inner = partial(subprocess.run, env=env) if choice else subprocess.run\n"
                "start = partial(inner, creationflags=0x08000000)\nstart(['authored.exe'])")
        self.assertEqual(check.python_sites(preamble + body),
                         [check.Site(len((preamble + body).splitlines()), 'subprocess.run', None)])

        alternatives = ("inner = partial(subprocess.run, creationflags=0x08000000) if choice else "
                        "partial(subprocess.run, creationflags=0)\n"
                        "start = partial(inner, env=env)\nstart(['authored.exe'])")
        sites = check.python_sites(preamble + alternatives)
        self.assertEqual({(site.line, site.kind) for site in sites},
                         {(len((preamble + alternatives).splitlines()), 'subprocess.run')})
        self.assertEqual({site.problem for site in sites},
                         {None, 'CREATE_NO_WINDOW is missing or delegated; supply exact review evidence'})

    def test_partial_discovery_keeps_imports_defaults_and_assignments(self):
        cases = [
            ("from functools import partial\n"
             "def dispatch(record_only):\n"
             "    from subprocess import run as action\n"
             "    if record_only:\n"
             "        action = print\n"
             "    start = partial(action)\n"
             "    start(['authored.exe'])"),
            ("import subprocess\nfrom functools import partial\n"
             "def dispatch(record_only, action=print):\n"
             "    if not record_only:\n"
             "        action = subprocess.run\n"
             "    start = partial(action)\n"
             "    start(['authored.exe'])"),
        ]
        for source in cases:
            with self.subTest(source=source):
                site, = check.python_sites(source)
                self.assertEqual((site.line, site.kind), (len(source.splitlines()), 'subprocess.run'))
                self.assertIn('CREATE_NO_WINDOW is missing', site.problem)

    def test_scalar_images_and_argument_prefixes_use_distinct_mutation_rules(self):
        preamble = ("import subprocess\nfrom functools import partial\n"
                    "tail = ['one.exe']\ntail[0] = 'two.exe'\n"
                    "options = {'label': '--one'}\noptions['label'] = '--two'\n")
        cases = [
            ("images = ['unused.exe'] + tail\n"
             "start = partial(subprocess.Popen, ['authored.exe'], -1, images[1], creationflags=0x08000000)\n"
             "start()", 'mutable process input'),
            ("images = ('unused.exe', options['label'])\n"
             "start = partial(subprocess.run, ['authored.exe'], executable=images[1], creationflags=0x08000000)\n"
             "start()", 'mutable process input'),
            ("start = partial(subprocess.run, ['authored.exe'] + ['--mode'] + tail, creationflags=0x08000000)\n"
             "start()", None),
            ("start = partial(subprocess.run, 'authored.exe --label ' + options['label'], creationflags=0x08000000)\n"
             "start()", None),
            ("start = partial(subprocess.run, [] + ['py.exe'], creationflags=0x08000000)\n"
             "start()", 'bare Python selector'),
            ("start = partial(subprocess.run, [] + [*inputs], creationflags=0x08000000)\n"
             "start()", 'expanded process positional arguments'),
        ]
        for body, expected in cases:
            with self.subTest(body=body):
                source = preamble + body
                site, = check.python_sites(source)
                self.assertEqual(site.line, len(source.splitlines()))
                if expected is None:
                    self.assertIsNone(site.problem)
                else:
                    self.assertIn(expected, site.problem)

    def test_partial_positional_placeholder_requires_review_before_slot_proof(self):
        source = ("import subprocess\nfrom functools import partial, Placeholder\n"
                  "start = partial(subprocess.Popen, ['authored.exe'], -1, Placeholder, None, "
                  "creationflags=0x08000000)\nstart('authored-image.exe')")
        site, = check.python_sites(source)
        self.assertEqual((site.line, site.kind), (4, 'subprocess.Popen'))
        self.assertIn('partial positional placeholder', site.problem)

    def test_git_wait_terminates_a_slow_child_instead_of_waiting_forever(self):
        original_run = check.subprocess.run

        def slow_git(_argv, **kwargs):
            allowance = kwargs.get('timeout')
            if allowance is not None:
                self.assertGreater(allowance, 0)
                self.assertLessEqual(allowance, 60)
                # Exercise real timeout termination/reaping without a minute-long test.
                kwargs['timeout'] = 0.05
            return original_run([sys.executable, '-c', 'import time; time.sleep(0.3)'], **kwargs)

        with patch.object(check.subprocess, 'run', side_effect=slow_git):
            with self.assertRaises(check.subprocess.TimeoutExpired):
                check.git(Path.cwd(), '--version')

    def test_missing_and_defeated_flags(self):
        for flags in ('', ', creationflags=0', ', creationflags=0x08000008', ', creationflags=0x08000010'):
            with self.subTest(flags=flags):
                self.assertEqual(len(self.bad('import subprocess\nsubprocess.run(["git"]'+flags+')')), 1)

    def test_valid_flags_and_platform_conditional(self):
        for flags in ('0x08000200', 'subprocess.CREATE_NO_WINDOW',
                      'getattr(subprocess, "CREATE_NO_WINDOW", 0)',
                      '0x08000000 if os.name == "nt" else 0'):
            with self.subTest(flags=flags):
                self.assertEqual(self.bad('import os, subprocess\nsubprocess.run(["git"], creationflags='+flags+')'), [])

    def test_unrelated_getattr_does_not_prove_flags(self):
        self.assertEqual(len(self.bad('import subprocess\nsubprocess.run(["git"], creationflags=getattr(fake, "CREATE_NO_WINDOW", 0))')), 1)

    def test_python_aliases_partials_and_object_members(self):
        sources = [
            'import subprocess as sp\nstart=sp.Popen\nagain=start\nagain(["git"])',
            'from subprocess import run as start\nstart(["git"])',
            'import functools, subprocess\nquiet=functools.partial(subprocess.run, text=True)\nquiet(["git"])',
            'import subprocess\nself.start = subprocess.Popen\nself.start(["git"])',
            'sp=__import__("subprocess")\nsp.run(["git"])',
            'import importlib\nsp=importlib.import_module("subprocess")\nsp.run(["git"])',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(self.bad(source))
        self.assertEqual(self.bad('import functools, subprocess\nquiet=functools.partial(subprocess.run, creationflags=0x08000000)\nquiet(["git"])'), [])

    def test_dynamic_and_flagless_apis_fail_closed(self):
        for call in ('os.system("git status")', 'os.execv("git", ["git"])',
                     'asyncio.create_subprocess_exec("git")', 'getattr(subprocess, name)(["git"])'):
            self.assertTrue(self.bad('import os, asyncio, subprocess\n'+call))
        self.assertTrue(self.bad('from subprocess import *\nrun(["git"])'))

    def test_ffi_flags_are_the_actual_creation_argument(self):
        self.assertFalse(self.bad('kernel.CreateProcessW(None, cmd, None, None, True, 0x08080000, None, None, si, pi)'))
        self.assertTrue(self.bad('kernel.CreateProcessW(None, cmd, None, None, True, 0x80000, None, None, si, pi)'))
        self.assertTrue(self.bad('start = kernel.CreateProcessW\nstart(None, cmd, None, None, True, 0, None, None, si, pi)'))
        self.assertTrue(check.rust_sites('use api::CreateProcessW as Start; unsafe { Start(a,b,c,d,e,0,f,g,h,i); }'))

    def test_multiprocessing_interpreter_launches_require_review(self):
        self.assertTrue(self.bad('import multiprocessing as mp\nmp.Process(target=work)'))
        self.assertTrue(self.bad('import multiprocessing as mp\ncontext=mp.get_context("spawn")\ncontext.Process(target=work)'))
        self.assertTrue(self.bad('from concurrent.futures import ProcessPoolExecutor\nProcessPoolExecutor()'))

    def test_bare_python_cannot_be_reviewed_away(self):
        for name in ('python', 'python3.13', 'pythonw.exe', 'py.exe'):
            site = self.bad('import subprocess\nsubprocess.run(['+repr(name)+', "x.py"], creationflags=0x08000000)')[0]
            self.assertTrue(site.interpreter)
        self.assertFalse(self.bad('import subprocess, sys\nsubprocess.run([sys.executable, "x.py"], creationflags=0x08000000)'))
        self.assertTrue(self.bad('import subprocess\ncommand=["python3.13", "x.py"]\nsubprocess.run(command, creationflags=0x08000000)')[0].interpreter)
        self.assertTrue(check.rust_sites('Command::new(std::env::var_os("PYTHON").unwrap_or_else(|| "python3.13".into()));')[0].interpreter)

    def test_actual_executable_overrides_require_an_explicit_interpreter(self):
        sources = [
            'import subprocess\nsubprocess.run(["git"], executable="python3.13", creationflags=0x08000000)',
            'import subprocess\nsubprocess.Popen(args=["git"], executable="py.exe", creationflags=0x08000000)',
            'import subprocess\nexe="pythonw.exe"\nsubprocess.run(["git"], executable=exe, creationflags=0x08000000)',
            'import functools, subprocess\nstart=functools.partial(subprocess.run, executable="python")\nstart(["git"], creationflags=0x08000000)',
            'import asyncio\nasyncio.create_subprocess_exec("git", executable="python3.13", creationflags=0x08000000)',
        ]
        for source in sources:
            with self.subTest(source=source):
                sites = self.bad(source)
                self.assertTrue(sites, 'the actual executable must be inspected')
                self.assertTrue(sites[-1].interpreter)
        self.assertFalse(self.bad('import subprocess, sys\nsubprocess.run(["git"], executable=sys.executable, creationflags=0x08000000)'))
        self.assertFalse(self.bad('import functools, subprocess, sys\nstart=functools.partial(subprocess.run, executable="python")\nstart(["git"], executable=sys.executable, creationflags=0x08000000)'))
        self.assertTrue(self.bad('import functools, subprocess, sys\nstart=functools.partial(subprocess.run, executable=sys.executable)\nstart(["git"], executable="python3.13", creationflags=0x08000000)')[0].interpreter)

    def test_rust_raw_interpreter_selectors_cannot_be_reviewed_away(self):
        for literal in ('r"python3.13"', 'r#"pythonw.exe"#', 'r###"py.exe"###'):
            with self.subTest(literal=literal), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = 'Command::new(' + literal + ');'
                site = check.rust_sites(source)[0]
                self.assertTrue(site.interpreter)
                (root/'launch.rs').write_text(source)
                review = {'path': 'launch.rs', 'line': site.line, 'kind': site.kind,
                          'sha256': check.digest(source), 'reason': 'flags set in the executor',
                          'evidence': [{'path': 'launch.rs', 'sha256': check.digest(source)}]}
                self.assertFalse(check.review_covers(root, 'launch.rs', source, site, [review]))
        source = 'Command::new(std::env::var_os("PYTHON").unwrap_or_else(|| r#"python3.13"#.into()));'
        self.assertTrue(check.rust_sites(source)[0].interpreter)

    def test_partial_bound_commands_require_an_explicit_interpreter(self):
        sources = [
            'import functools, subprocess\nstart=functools.partial(subprocess.run, ["python3.13", "job.py"])\nstart(creationflags=0x08000000)',
            'from functools import partial as bind\nimport subprocess\nstart=bind(subprocess.Popen, ["py.exe"])\nstart(creationflags=0x08000000)',
            'import functools, subprocess\nstart=functools.partial(functools.partial(subprocess.Popen, ["pythonw.exe"]))\nstart(creationflags=0x08000000)',
            'import functools, subprocess\nfunctools.partial(subprocess.run, ["python3.13"])(creationflags=0x08000000)',
            'import functools, asyncio\nstart=functools.partial(asyncio.create_subprocess_exec, "python3.13", "job.py")\nstart(creationflags=0x08000000)',
            'import functools, subprocess\nstart=functools.partial(subprocess.run, args=["git"])\nstart(args=["python3.13"], creationflags=0x08000000)',
        ]
        for source in sources:
            with self.subTest(source=source):
                sites = self.bad(source)
                self.assertTrue(sites, 'bound command arguments must be inspected')
                self.assertTrue(sites[-1].interpreter)
        self.assertFalse(self.bad('import functools, subprocess, sys\nstart=functools.partial(subprocess.run, [sys.executable, "job.py"])\nstart(creationflags=0x08000000)'))
        self.assertFalse(self.bad('import functools, subprocess\nstart=functools.partial(subprocess.run, ["git"])\nstart(creationflags=0x08000000)'))
        self.assertFalse(self.bad('import functools, subprocess, sys\nstart=functools.partial(subprocess.run, args=["python3.13"])\nstart(args=[sys.executable], creationflags=0x08000000)'))

    def test_partial_ffi_flags_use_the_combined_argument_positions(self):
        for flags in ('0x08000000', '0', '0x08000008'):
            source = ('import functools\nstart=functools.partial(kernel.CreateProcessW, None, cmd)\n'
                      'start(None, None, True, '+flags+', None, None, si, pi)')
            with self.subTest(flags=flags):
                sites = check.python_sites(source)
                self.assertEqual(len(sites), 1)
                self.assertEqual(bool(sites[0].problem), flags != '0x08000000')

    def test_rust_aliases_chains_and_ffi_are_candidates(self):
        source = 'use std::process::Command as Start; fn f() { Start::new("git").output(); child.spawn(); CreateProcessW(a,b,c,d,e,0,f,g,h,i); }'
        self.assertEqual([s.kind for s in check.rust_sites(source)],
                         ['Rust Command::new', 'Rust output', 'Rust spawn', 'Rust CreateProcessW'])

    def test_rust_ignores_launch_text_in_comments_strings_and_raw_fixtures(self):
        source = '''// Command::new("git").spawn();
/* outer /* nested */ Command::new("git").output(); */
let fixture = r##"Command::new("python").spawn();"##;
let text = "child.output()";
Command::new("git").status();'''
        self.assertEqual(len(check.rust_sites(source)), 2)

    def test_review_requires_exact_source_and_exact_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = 'fn f() { Command::new("git").output(); }'
            site = check.rust_sites(source)[0]
            (root/'executor.rs').write_text('creation_flags(0x08000000)', encoding='utf-8')
            review = {'path': 'main.rs', 'line': site.line, 'kind': site.kind,
                      'sha256': check.digest(source), 'reason': 'executor supplies the no-window flag',
                      'evidence': [{'path': 'executor.rs', 'sha256': check.digest((root/'executor.rs').read_text())}]}
            self.assertTrue(check.review_covers(root, 'main.rs', source, site, [review]))
            self.assertFalse(check.review_covers(root, 'main.rs', source+' ', site, [review]))
            (root/'executor.rs').write_text('creation_flags(0)', encoding='utf-8')
            self.assertFalse(check.review_covers(root, 'main.rs', source, site, [review]))
            self.assertFalse(check.review_covers(root, 'main.rs', source, site, [{**review, 'evidence': []}]))

    def test_git_merge_inventory_rejects_new_starts_and_stale_reviews(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check.git(root, 'init', '--quiet')
            # The empty tree needs no commit or identity. Both staged and
            # untracked source additions are inspected against this tree.
            empty = check.git(root, 'hash-object', '-w', '-t', 'tree', '--stdin').decode().strip()
            (root/'launch.py').write_text('import subprocess\nsubprocess.run(["git"])\n')
            def gate():
                with contextlib.redirect_stdout(io.StringIO()):
                    return check.main(['--root', str(root), '--base', empty])
            self.assertTrue(gate())

            (root/'launch.py').write_text('import subprocess\nsubprocess.run(["git"], creationflags=0x08000000)\n')
            check.git(root, 'add', 'launch.py')
            self.assertFalse(gate())
            rust = 'fn run() { Command::new("git").creation_flags(0x08000000).spawn(); }'
            (root/'launch.rs').write_text(rust)
            self.assertTrue(gate())
            reviews = [{'path': 'launch.rs', 'line': s.line, 'kind': s.kind,
                        'sha256': check.digest(rust), 'reason': 'this command sets NO_WINDOW before spawn',
                        'evidence': [{'path': 'launch.rs', 'sha256': check.digest(rust)}]}
                       for s in check.rust_sites(rust)]
            (root/'tools').mkdir()
            (root/'tools/process_start_reviews.json').write_text(json.dumps(reviews))
            self.assertFalse(gate())
            (root/'launch.rs').write_text(rust.replace('0x08000000', '0'))
            self.assertTrue(gate())

    def test_native_python_fallback_selects_the_command_line(self):
        calls = [
            '_winapi.CreateProcess(None, "python3.13 -V", None, None, False, 0x08000000, None, None, si)',
            'kernel.CreateProcessW(None, \'"pythonw.exe" -V\', None, None, False, 0x08000000, None, None, si, pi)',
            'kernel.CreateProcessAsUserW(token, None, "py.exe -V", None, None, False, 0x08000000, None, None, si, pi)',
            'kernel.CreateProcessWithLogonW(user, domain, None, 0, None, "python3.13 -V", 0x08000000, None, None, si, pi)',
            'kernel.CreateProcessWithTokenW(token, 0, None, "python -V", 0x08000000, None, None, si, pi)',
            'kernel.CreateProcessAsUserW(token, "pythonw.exe", "-V", None, None, False, 0x08000000, None, None, si, pi)',
            'kernel.CreateProcessA(None, b\'"python3.13" -V\', None, None, False, 0x08000000, None, None, si, pi)',
        ]
        for call in calls:
            with self.subTest(call=call):
                self.assertTrue(check.python_sites('import _winapi\n'+call)[-1].interpreter)

    def test_native_python_aliases_and_partial_fallbacks(self):
        sources = [
            'import _winapi\nstart=_winapi.CreateProcess\nstart(None, "python3.13 -V", None, None, False, 0x08000000, None, None, si)',
            'import functools\nstart=functools.partial(kernel.CreateProcessW, None, "py.exe -V")\nstart(None, None, False, 0x08000000, None, None, si, pi)',
            'command="pythonw.exe -V"\napplication=None\nkernel.CreateProcessW(application, command, None, None, False, 0x08000000, None, None, si, pi)',
            'application="tools/interpreter.exe" if chosen else None\nkernel.CreateProcessW(application, "python -V", None, None, False, 0x08000000, None, None, si, pi)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(check.python_sites(source)[-1].interpreter)

    def test_native_python_flags_and_non_program_fields(self):
        calls = [
            'kernel.CreateProcessAsUserW("python", "tools/interpreter.exe", "python -V", None, None, False, FLAGS, None, None, si, pi)',
            'kernel.CreateProcessWithLogonW("py.exe", domain, None, 0, "tools/interpreter.exe", "python -V", FLAGS, None, None, si, pi)',
            'kernel.CreateProcessWithTokenW("pythonw.exe", 0, "tools/interpreter.exe", "python -V", FLAGS, None, None, si, pi)',
        ]
        for call in calls:
            for flags in ('0x08000000', '0', '0x08000008'):
                with self.subTest(call=call, flags=flags):
                    site = check.python_sites(call.replace('FLAGS', flags))[-1]
                    self.assertFalse(site.interpreter, 'token/user/argv display text is not the selected program')
                    self.assertEqual(bool(site.problem), flags != '0x08000000')

    def test_native_rust_fallback_selectors(self):
        calls = [
            'CreateProcessW(null(), w!("python3.13 -V"), a,b,false,0x08000000,c,d,si,pi);',
            'CreateProcessAsUserW(token, null(), w!(r#""pythonw.exe" -V"#), a,b,false,0x08000000,c,d,si,pi);',
            'CreateProcessWithLogonW(user,domain,password,0,null(),w!("py.exe -V"),0x08000000,c,d,si,pi);',
            'CreateProcessWithTokenW(token,0,null(),b"python3.13\\0".as_ptr(),0x08000000,c,d,si,pi);',
            'CreateProcessAsUserW(token,w!("pythonw.exe"),w!("-V"),a,b,false,0x08000000,c,d,si,pi);',
        ]
        for call in calls:
            with self.subTest(call=call):
                self.assertTrue(check.rust_sites(call)[0].interpreter)

    def test_native_rust_aliases_and_non_program_fields(self):
        source = 'use api::CreateProcessWithTokenW as Start; Start(token,0,null(),w!("python -V"),0x08000000,c,d,si,pi);'
        self.assertTrue(check.rust_sites(source)[0].interpreter)
        source = 'CreateProcessWithLogonW(w!("python"),domain,password,0,w!("tools/interpreter.exe"),w!("python -V"),0x08000000,c,d,si,pi);'
        self.assertFalse(check.rust_sites(source)[0].interpreter)
        source = 'CreateProcessW(if choose { w!("tools/interpreter.exe") } else { null() }, w!("python -V"),a,b,false,0x08000000,c,d,si,pi);'
        self.assertTrue(check.rust_sites(source)[0].interpreter)

    def test_rebound_flag_constants_do_not_keep_earlier_proof(self):
        setups = [
            'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\nflags=0',
            'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\nflags: int=0',
            'import subprocess\nfrom subprocess import CREATE_NO_WINDOW as flags\nflags=0',
            'import subprocess\nself.flags=subprocess.CREATE_NO_WINDOW\nself.flags=0\nflags=self.flags',
            'import subprocess\nsubprocess.CREATE_NO_WINDOW=0\nflags=subprocess.CREATE_NO_WINDOW',
        ]
        for setup in setups:
            with self.subTest(setup=setup):
                self.assertTrue(self.bad(setup+'\nsubprocess.run(["git"],creationflags=flags)'))

    def test_mutated_flags_need_fresh_proof(self):
        writes = ['flags |= subprocess.DETACHED_PROCESS', 'flags &= 0',
                  'flags ^= 0x08000000', 'if (flags := 0): pass']
        for write in writes:
            source = 'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\n'+write+'\nsubprocess.run(["git"],creationflags=flags)'
            with self.subTest(write=write):
                self.assertTrue(self.bad(source))
        source = 'import functools,subprocess\nflags=subprocess.CREATE_NO_WINDOW\nflags &= 0\nstart=functools.partial(subprocess.run,creationflags=flags)\nstart(["git"])'
        self.assertTrue(self.bad(source))
        source = 'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\nflags &= 0\nkernel.CreateProcessW(None,cmd,None,None,False,flags,None,None,si,pi)'
        self.assertTrue(self.bad(source))

    def test_other_python_bindings_invalidate_flag_proof(self):
        sources = [
            'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\nfor flags in [0]:\n subprocess.run(["git"],creationflags=flags)',
            'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\ndef run(flags=0):\n subprocess.run(["git"],creationflags=flags)',
            'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\n[subprocess.run(["git"],creationflags=flags) for flags in [0]]',
            'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\nwith context as flags:\n subprocess.run(["git"],creationflags=flags)',
            'import subprocess\nflags=subprocess.CREATE_NO_WINDOW\nmatch 0:\n case flags:\n  subprocess.run(["git"],creationflags=flags)',
            'import subprocess as sp\nimport subprocess\ndef run(sp):\n subprocess.run(["git"],creationflags=sp.CREATE_NO_WINDOW)',
            'from subprocess import run as start,CREATE_NO_WINDOW as flags\ndef execute(start,flags=0):\n start(["git"],creationflags=flags)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(self.bad(source))

    def test_shadowed_flag_modules_and_platform_selectors_need_review(self):
        sources = [
            'import subprocess\nsubprocess=fake\nsubprocess.run(["git"],creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))',
            'import os,subprocess\ndef run(os):\n subprocess.run(["git"],creationflags=0x08000000 if os.name == "nt" else 0)',
            'import sys,subprocess\ndef run(sys):\n subprocess.run(["git"],creationflags=0x08000000 if sys.platform == "win32" else 0)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(self.bad(source))

    def test_stable_flag_bindings_still_prove_no_window(self):
        sources = [
            'import subprocess as sp\nflags=sp.CREATE_NO_WINDOW\nother=flags\nsp.run(["git"],creationflags=other)',
            'from subprocess import CREATE_NO_WINDOW as hidden,run\nrun(["git"],creationflags=hidden)',
            'import subprocess\nflags,priority=subprocess.CREATE_NO_WINDOW,0x4000\nsubprocess.run(["git"],creationflags=flags|priority)',
            'sp=__import__("subprocess")\nflags=getattr(sp,"CREATE_NO_WINDOW",0)\nsp.run(["git"],creationflags=flags)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertFalse(self.bad(source))

    def test_competing_imports_do_not_prove_flag_constants(self):
        setups = [
            'from helpers import flags\nif choice:\n from subprocess import CREATE_NO_WINDOW as flags',
            'from subprocess import CREATE_NO_WINDOW as flags\nif choice:\n from helpers import flags',
            'import helpers as sp\nif choice:\n import subprocess as sp\nflags=sp.CREATE_NO_WINDOW',
            'import subprocess as sp\nif choice:\n import helpers as sp\nflags=getattr(sp,"CREATE_NO_WINDOW",0)',
            'flags=0\nfrom subprocess import CREATE_NO_WINDOW as flags',
            'from .subprocess import CREATE_NO_WINDOW as flags',
            'from subprocess import CREATE_NO_WINDOW as flags\nif choice:\n from . import flags',
        ]
        for setup in setups:
            with self.subTest(setup=setup):
                self.assertTrue(self.bad('import subprocess\n'+setup+'\nsubprocess.run(["git"],creationflags=flags)'))

    def test_process_import_origins_survive_later_imports(self):
        setups = [
            'from subprocess import Popen as start\nif choice:\n from helpers import start\nstart(["git"])',
            'import subprocess as process\nif choice:\n import helpers as process\nprocess.run(["git"])',
            'from subprocess import run as imported\nif choice:\n from helpers import imported\nself.start=imported\nself.start(["git"])',
            'import asyncio as process\nif choice:\n import helpers as process\nprocess.create_subprocess_exec("git")',
            'from os import system as start\nif choice:\n from helpers import start\nstart("git")',
            'import subprocess as process\nif choice:\n from . import process\nprocess.run(["git"],creationflags=0x08000000)',
        ]
        for source in setups:
            with self.subTest(source=source):
                self.assertTrue(self.bad(source), 'all known process origins must remain candidates')

    def test_ambiguous_apis_need_review_even_with_literal_flags(self):
        for setup in (
            'from subprocess import run as start\nif choice:\n from helpers import start',
            'from helpers import start\nif choice:\n from subprocess import run as start',
        ):
            with self.subTest(setup=setup):
                sites = self.bad(setup+'\nstart(["git"],creationflags=0x08000000)')
                self.assertTrue(sites)
                self.assertIn('ambiguous', sites[-1].problem)
        source = 'from subprocess import run as start\nif choice:\n from os import system as start\nstart("git",creationflags=0x08000000)'
        self.assertEqual({s.kind for s in self.bad(source)}, {'subprocess.run', 'os.system'})

    def test_competing_partial_imports_keep_bound_interpreters(self):
        for setup in (
            'from functools import partial as bind\nif choice:\n from helpers import bind',
            'from helpers import bind\nif choice:\n from functools import partial as bind',
        ):
            source = setup+'\nimport subprocess\nstart=bind(subprocess.run,["python3.13"])\nstart(creationflags=0x08000000)'
            with self.subTest(setup=setup):
                sites = self.bad(source)
                self.assertTrue(sites, 'competing partial imports must retain the bound command')
                self.assertTrue(sites[-1].interpreter)
        source = 'from functools import partial as bind\nif choice:\n from helpers import bind\nstart=bind(kernel.CreateProcessW,None,"py.exe -V")\nstart(None,None,False,0x08000000,None,None,si,pi)'
        sites = self.bad(source)
        self.assertTrue(sites)
        self.assertTrue(sites[-1].interpreter)
        source = 'from functools import partial as bind\nif choice:\n from helpers import bind\nimport subprocess\nstart=bind(subprocess.run,["git"])\nstart(creationflags=0x08000000)'
        sites = self.bad(source)
        self.assertTrue(sites)
        self.assertIn('ambiguous', sites[-1].problem)

    def test_same_origin_imports_and_stable_aliases_still_work(self):
        sources = [
            'import subprocess as sp\nif choice:\n import subprocess as sp\nsp.run(["git"],creationflags=sp.CREATE_NO_WINDOW)',
            'from subprocess import run as start,CREATE_NO_WINDOW as flags\nif choice:\n from subprocess import run as start,CREATE_NO_WINDOW as flags\nstart(["git"],creationflags=flags)',
            'import subprocess\nfirst=subprocess.run\nsecond=first\nsecond(["git"],creationflags=subprocess.CREATE_NO_WINDOW)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertFalse(self.bad(source))

    def test_gui_and_case_variant_sources_use_their_language_parser(self):
        cases = {
            'launch.pyw': 'import subprocess\nsubprocess.run(["py.exe"],creationflags=0x08000000)',
            'launch.PYW': 'import subprocess\nsubprocess.run(["py.exe"],creationflags=0x08000000)',
            'launch.Py': 'import subprocess\nsubprocess.run(["py.exe"],creationflags=0x08000000)',
            '.py': 'import subprocess\nsubprocess.run(["py.exe"],creationflags=0x08000000)',
            '.pyw': 'import subprocess\nsubprocess.run(["py.exe"],creationflags=0x08000000)',
            'launch.RS': 'Command::new("py.exe");',
            'launch.rS': 'Command::new("py.exe");',
        }
        for path, source in cases.items():
            with self.subTest(path=path):
                sites = check.inspect(path, source)
                self.assertTrue(sites, 'supported source variants must not disappear')
                self.assertTrue(sites[0].interpreter)

    def test_gui_sources_enter_untracked_staged_and_all_inventories(self):
        for path in ('launch.pyw', 'launch.PYW', 'launch.PY', '.py', '.pyw'):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                check.git(root, 'init', '--quiet')
                empty = check.git(root, 'hash-object', '-w', '-t', 'tree', '--stdin').decode().strip()
                source = root/path
                source.write_text('import subprocess\nsubprocess.run(["git"])\n', encoding='utf-8-sig')
                def gate(*args):
                    with contextlib.redirect_stdout(io.StringIO()):
                        return check.main(['--root', str(root), '--base', empty, *args])
                self.assertTrue(gate(), 'untracked GUI source must be inspected')
                check.git(root, 'add', path)
                self.assertTrue(gate(), 'staged GUI source must be inspected')
                self.assertTrue(gate('--all'), 'all-source audits must include GUI source')
                source.write_text('import subprocess,sys\nsubprocess.run([sys.executable,"job.py"],creationflags=0x08000200)\n')
                self.assertFalse(gate(), 'an explicit windowless start remains valid')
                source.write_text('import subprocess\nsubprocess.run(["python3.13"],creationflags=0x08000200)\n')
                self.assertTrue(gate(), 'GUI starts still require an explicit interpreter')

    def test_rust_case_variants_enter_git_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check.git(root, 'init', '--quiet')
            empty = check.git(root, 'hash-object', '-w', '-t', 'tree', '--stdin').decode().strip()
            (root/'launch.RS').write_text('Command::new("py.exe");')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(check.main(['--root', str(root), '--base', empty]))
            (root/'notes.txt').write_text('Command::new("py.exe");')
            check.git(root, 'add', 'notes.txt')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(check.main(['--root', str(root), '--all']), 'unrelated text remains outside the source inventory')

    def test_expanded_keywords_supply_actual_flags_and_commands(self):
        good = [
            'import subprocess\nsubprocess.run(["git"],**{"creationflags":0x08000000})',
            'import subprocess,sys\nsubprocess.run(**{"args":[sys.executable,"job.py"],"creationflags":0x08000200})',
            'import subprocess\nsubprocess.run(["git"],creationflags=0x08000000,**{"timeout":10})',
            'import functools,subprocess\nstart=functools.partial(subprocess.run,**{"creationflags":0x08000000})\nstart(["git"])',
        ]
        for source in good:
            with self.subTest(source=source):
                self.assertFalse(self.bad(source), 'literal keyword bundles can prove a windowless start')
        self.assertTrue(self.bad('import subprocess\nsubprocess.run(["git"],**{"creationflags":0})'))

    def test_expanded_keywords_override_partial_flag_defaults(self):
        prefix = 'import functools,subprocess\nstart=functools.partial(subprocess.run,creationflags=0x08000000)\n'
        for mapping in ('{"creationflags":0}', '{"creationflags":0x08000008}',
                        '{**{"creationflags":0}}', '{"timeout":10,**{"creationflags":0}}'):
            with self.subTest(mapping=mapping):
                sites = self.bad(prefix+'start(["git"],**'+mapping+')')
                self.assertTrue(sites, 'expanded call keywords replace partial defaults')
        source = 'import functools,subprocess\ninner=functools.partial(subprocess.run,creationflags=0x08000000)\nouter=functools.partial(inner,**{"creationflags":0})\nouter(["git"])'
        self.assertTrue(self.bad(source))

    def test_expanded_program_selectors_are_inspected(self):
        sources = [
            'import subprocess\nsubprocess.run(**{"args":["python3.13"],"creationflags":0x08000000})',
            'import subprocess\nsubprocess.run(["git"],**{"executable":"py.exe","creationflags":0x08000000})',
            'import functools,subprocess\nstart=functools.partial(subprocess.run,creationflags=0x08000000)\nstart(["git"],**{"executable":"pythonw.exe"})',
            'import functools,subprocess,sys\nstart=functools.partial(subprocess.run,args=[sys.executable],creationflags=0x08000000)\nstart(**{"args":["python3.13"]})',
            'import asyncio\nasyncio.create_subprocess_exec("git",**{"executable":"python","creationflags":0x08000000})',
        ]
        for source in sources:
            with self.subTest(source=source):
                sites = check.python_sites(source)
                self.assertTrue(sites)
                self.assertTrue(sites[-1].interpreter)
        source = 'import functools,subprocess,sys\nstart=functools.partial(subprocess.run,executable="python",creationflags=0x08000000)\nstart(["git"],**{"executable":sys.executable})'
        self.assertFalse(self.bad(source), 'the effective explicit override replaces the earlier selector')

    def test_literal_keyword_mapping_overwrite_order(self):
        prefix = 'import subprocess\nsubprocess.run(["git"],**'
        safe = ['{**{"creationflags":0},"creationflags":0x08000000}',
                '{"creationflags":0,**{"creationflags":0x08000000}}',
                '{"creationflags":0,"creationflags":0x08000000}']
        for mapping in safe:
            with self.subTest(mapping=mapping):
                self.assertFalse(self.bad(prefix+mapping+')'))
        self.assertTrue(self.bad(prefix+'{"creationflags":0x08000000,**{"creationflags":0}})'))

    def test_opaque_keyword_expansions_do_not_preserve_partial_proof(self):
        prefix = 'import functools,subprocess\nstart=functools.partial(subprocess.run,creationflags=0x08000000)\n'
        sources = [prefix+'start(["git"],**options)',
                   prefix+'options={"creationflags":0}\nstart(["git"],**options)',
                   prefix+'start(["git"],**dict(creationflags=0))',
                   prefix+'start(["git"],**{**options,"timeout":10})',
                   prefix+'start(["git"],**{field:0})']
        for source in sources:
            with self.subTest(source=source):
                sites = self.bad(source)
                self.assertTrue(sites)
                self.assertIn('opaque', sites[-1].problem)

    def test_literal_positional_expansions_inspect_interpreters(self):
        calls = ['subprocess.run(*(["python3.13"],),creationflags=0x08000000)',
                 'subprocess.Popen(*[*([],),["py.exe"]][1:],creationflags=0x08000000)',
                 'subprocess.run(*(*(["pythonw"],),),creationflags=0x08000000)',
                 'asyncio.create_subprocess_exec(*("python.exe","-V"),creationflags=0x08000000)']
        # The subscript is opaque and still requires review; literal forms also
        # expose the actual selector and cannot be exempted by a review.
        for call in calls:
            with self.subTest(call=call):
                sites = self.bad('import subprocess,asyncio\n'+call)
                self.assertTrue(sites)
                if '[1:]' not in call:
                    self.assertTrue(sites[-1].interpreter)

    def test_literal_argv_expansions_inspect_first_program_only(self):
        for argv in ('[*["python3.13"],"-V"]', '[*(),*(*["py.exe"],),"-V"]',
                     '(*[],*[*["pythonw"]],"-V")'):
            with self.subTest(argv=argv):
                sites = self.bad('import subprocess\nsubprocess.run('+argv+',creationflags=0x08000000)')
                self.assertTrue(sites)
                self.assertTrue(sites[-1].interpreter)
        self.assertFalse(self.bad('import subprocess\nsubprocess.run(["git",*arguments],creationflags=0x08000000)'))

    def test_literal_partial_factory_and_prefix_expansions(self):
        sources = [
            'start=functools.partial(subprocess.run,*(["python"],),creationflags=0x08000000)\nstart()',
            'start=functools.partial(*(subprocess.run,["python3.13"]),creationflags=0x08000000)\nstart()',
            'inner=functools.partial(*(subprocess.run,),creationflags=0x08000000)\nstart=functools.partial(*(inner,["py.exe"]))\nstart()',
            'start=functools.partial(*(kernel.CreateProcessW,None,"python3.13 -V",None,None,False))\nstart(*(0x08000000,None,None,None,None))',
        ]
        for source in sources:
            with self.subTest(source=source):
                sites = self.bad('import functools,subprocess\n'+source)
                self.assertTrue(sites)
                self.assertTrue(sites[-1].interpreter)

    def test_expanded_native_arguments_use_actual_flag_positions(self):
        for api, fields in [('CreateProcessW', 'None,"python3.13 -V",None,None,False'),
                            ('CreateProcessAsUserW', 'token,None,"py.exe -V",None,None,False'),
                            ('CreateProcessWithLogonW', 'user,domain,password,0,None,"pythonw -V"'),
                            ('CreateProcessWithTokenW', 'token,0,None,"python -V"')]:
            for flags in ('0x08000000', '0x08000008'):
                with self.subTest(api=api, flags=flags):
                    source = 'kernel.'+api+'(*('+fields+',),*('+flags+',None,None,None,None))'
                    sites = self.bad(source)
                    self.assertTrue(sites)
                    self.assertTrue(sites[-1].interpreter)
            safe = 'kernel.'+api+'(*('+fields.replace('None,"', '"worker.exe","', 1)+',),*(0x08000000,None,None,None,None))'
            self.assertFalse(self.bad(safe), safe)
        self.assertIn('defeats', self.bad('kernel.CreateProcessW(*("worker.exe","args",None,None,False,0x08000008,None,None,None,None))')[-1].problem)

    def test_opaque_positional_expansions_require_exact_review(self):
        sources = [
            'subprocess.run(*arguments,creationflags=0x08000000)',
            'subprocess.run(*(*arguments,),creationflags=0x08000000)',
            'subprocess.run([*arguments,"--version"],creationflags=0x08000000)',
            'argv=[*arguments]\nsubprocess.run(argv,creationflags=0x08000000)',
            'start=functools.partial(subprocess.run,creationflags=0x08000000)\nstart(*arguments)',
            'start=functools.partial(subprocess.run,*arguments,creationflags=0x08000000)\nstart()',
            'kernel.CreateProcessW(*arguments,creationflags=0x08000000)',
        ]
        for source in sources:
            with self.subTest(source=source):
                sites = self.bad('import functools,subprocess\n'+source)
                self.assertTrue(sites)
                self.assertIn('opaque', sites[-1].problem)

    def test_opaque_expansions_retain_visible_fallback_selectors(self):
        sources = ['import subprocess\nsubprocess.run(*arguments,["python3.13"],creationflags=0x08000000)',
                   'import subprocess\nsubprocess.run([*arguments,"py.exe"],creationflags=0x08000000)',
                   'kernel.CreateProcessW(*arguments,None,"pythonw -V",None,None,False,0x08000000,None,None,None,None)']
        for source in sources:
            with self.subTest(source=source):
                sites = self.bad(source)
                self.assertTrue(sites)
                self.assertTrue(sites[-1].interpreter)

    def test_expanded_explicit_interpreters_and_empty_prefixes_pass(self):
        sources = ['subprocess.run(*(),*([sys.executable,"-V"],),creationflags=0x08000000)',
                   'subprocess.run([*(),sys.executable,*arguments],creationflags=0x08000000)',
                   'start=functools.partial(*(subprocess.run,[sys.executable]),creationflags=0x08000000)\nstart()',
                   'start=functools.partial(*(subprocess.run,),creationflags=0x08000000)\nstart(*(["git"],))']
        for source in sources:
            with self.subTest(source=source):
                self.assertFalse(self.bad('import functools,subprocess,sys\n'+source))

    def test_process_parameter_defaults_are_discovered(self):
        sources = [
            'def launch(start=subprocess.run):\n start(["git"])',
            'def launch(start=subprocess.Popen,/):\n start(["git"])',
            'def launch(*,start=subprocess.run):\n start(["git"])',
            'async def launch(start=asyncio.create_subprocess_exec):\n await start("git")',
            'launch=lambda start=subprocess.run:start(["git"])',
            'def launch(module=subprocess):\n module.run(["git"])',
            'def launch(start=os.system):\n start("git")',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(self.bad('import subprocess,asyncio,os\n'+source))

    def test_parameter_defaults_do_not_prove_supplied_callables_or_flags(self):
        sources = [
            'def launch(start=subprocess.run):\n start(["git"],creationflags=0x08000000)',
            'def launch(module=subprocess):\n module.run(["git"],creationflags=0x08000000)',
            'def launch(flags=0x08000000):\n subprocess.run(["git"],creationflags=flags)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(self.bad('import subprocess\n'+source))

    def test_default_program_arguments_remain_visible(self):
        sources = [
            'import subprocess\ndef launch(argv=["python3.13"]):\n subprocess.run(argv,creationflags=0x08000000)',
            'import subprocess\ndef launch(*,program="py.exe"):\n subprocess.run(["git"],executable=program,creationflags=0x08000000)',
            'def launch(application=None,command_line="pythonw -V"):\n kernel.CreateProcessW(application,command_line,None,None,False,0x08000000,None,None,None,None)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(any(site.interpreter for site in self.bad(source)))

    def test_default_partial_executors_retain_bound_selectors(self):
        sources = [
            'def launch(start=functools.partial(subprocess.run,["python3.13"],creationflags=0x08000000)):\n start()',
            'def launch(*,start=functools.partial(subprocess.run,executable="py.exe",creationflags=0x08000000)):\n start(["git"])',
            'launch=lambda start=functools.partial(subprocess.run,["pythonw"],creationflags=0x08000000):start()',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(any(site.interpreter for site in self.bad('import functools,subprocess\n'+source)))
        safe = 'import functools,subprocess,sys\ndef launch(start=functools.partial(subprocess.run,executable="python",creationflags=0x08000000)):\n start(["git"],executable=sys.executable)'
        sites=self.bad(safe)
        self.assertTrue(sites)
        self.assertFalse(any(site.interpreter for site in sites))

    def test_default_executor_aliases_and_competing_defaults_are_preserved(self):
        source='import functools,subprocess\ndef first(start=functools.partial(subprocess.run,["git"],creationflags=0x08000000)):\n again=start\n again()\ndef second(start=functools.partial(subprocess.run,["python3.13"],creationflags=0x08000000)):\n again=start\n again()'
        sites=self.bad(source)
        self.assertTrue(any(site.line==4 and site.interpreter for site in sites))
        self.assertTrue(any(site.line==7 and site.interpreter for site in sites))

    def test_competing_native_defaults_keep_their_own_argument_layouts(self):
        source='import functools\ndef first(start=functools.partial(kernel.CreateProcessAsUserW,token,"worker.exe","args",None,None,False,0x08000000,None,None,None,None)):\n start()\ndef second(start=functools.partial(kernel.CreateProcessWithLogonW,"python3.13",domain,password,0,"worker.exe","args",0x08000000,None,None,None,None)):\n start()'
        sites=self.bad(source)
        self.assertTrue(sites)
        self.assertFalse(any(site.interpreter for site in sites), 'a username is not a program selector')

    def test_default_cycles_and_unrelated_defaults_do_not_invent_launches(self):
        self.assertEqual(check.python_sites('def launch(value=None):\n return value\nlaunch("ordinary")'),[])
        self.assertEqual(check.python_sites('def launch(start=start):\n start("ordinary")'),[])
        self.assertFalse(self.bad('import subprocess\nsubprocess.run(["git"],creationflags=0x08000000)'))

    def test_advancing_main_uses_the_branch_merge_base(self):
        calls = []
        def git(_root, *args):
            calls.append(args)
            return {('cat-file', '-t', 'main'): b'commit\n',
                    ('merge-base', 'main', 'HEAD'): b'common\n'}.get(args, b'')
        with tempfile.TemporaryDirectory() as directory, patch.object(check, 'git', side_effect=git):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(check.main(['--root', directory, '--base', 'main']))
        self.assertIn(('diff', '--name-only', '-z', '--diff-filter=ACMRT', 'common', '--'), calls)

    def test_conditional_executor_and_module_origins_are_retained(self):
        values = ['subprocess.run if selected else replacement',
                  'replacement or subprocess.run', 'selected and subprocess.Popen',
                  '(replacement or subprocess.run) if selected else subprocess.Popen']
        for value in values:
            with self.subTest(value=value):
                sites = self.bad('import subprocess\nstart='+value+'\nstart(["git"])')
                self.assertTrue(sites)
                self.assertTrue(any(s.kind.startswith('subprocess.') for s in sites))
        self.assertTrue(self.bad('import subprocess\napi=replacement or subprocess\napi.run(["git"])'))

    def test_conditional_partial_prefixes_keep_their_own_native_layout(self):
        prefix = 'import functools\n'
        logon = 'functools.partial(kernel.CreateProcessWithLogonW,"python3.13","domain","password",0,"tool.exe","--label py.exe",0x08000000)'
        ordinary = 'functools.partial(kernel.CreateProcessW,None,"pythonw.exe worker.py",None,None,False,0x08000000)'
        sites = check.python_sites(prefix+'start='+logon+' if selected else '+ordinary+'\nstart()')
        self.assertTrue(sites)
        self.assertTrue(any(s.interpreter and s.kind.endswith('CreateProcessW') for s in sites))
        self.assertFalse(any(s.interpreter and s.kind.endswith('CreateProcessWithLogonW') for s in sites))

    def test_conditional_defaults_and_member_aliases_require_exact_review(self):
        sources = ['import subprocess\ndef launch(start=replacement or subprocess.run):\n start(["git"],creationflags=0x08000000)',
                   'import subprocess\nself.start=replacement or subprocess.Popen\nself.start(["git"],creationflags=0x08000000)',
                   'import subprocess\nstart=subprocess.run if selected else replacement\nagain=start\nagain(["git"],creationflags=0x08000000)']
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(self.bad(source))

    def test_conditional_partial_overrides_use_effective_flags(self):
        prefix = ('import functools,subprocess\nstart=functools.partial(subprocess.run,creationflags=8) '
                  'if selected else functools.partial(subprocess.run,creationflags=0)\n')
        self.assertEqual(self.bad(prefix+'start(["git"],creationflags=0x08000000)'), [])
        sites = self.bad(prefix+'start(["git"],creationflags=0x08000008)')
        self.assertTrue(sites)
        self.assertTrue(all('defeats windowless' in s.problem for s in sites))

    def test_boolean_program_and_executable_selectors_cannot_hide_interpreters(self):
        values = ['override or ["python3.13","worker.py"]',
                  'selected and ["pythonw.exe","worker.py"]',
                  '[override or "py.exe", "worker.py"]']
        for value in values:
            with self.subTest(value=value):
                sites = check.python_sites('import subprocess\nsubprocess.run('+value+',creationflags=0x08000000)')
                self.assertTrue(any(s.interpreter for s in sites))
        sites = check.python_sites('import subprocess\nsubprocess.run(["git"],executable=override or "python.exe",creationflags=0x08000000)')
        self.assertTrue(any(s.interpreter for s in sites))
        self.assertEqual(self.bad('import sys,subprocess\nsubprocess.run([sys.executable,override or "python3.13"],creationflags=0x08000000)'), [])

    def test_nested_conditional_alias_cycles_terminate(self):
        source = 'import subprocess\nstart=other if selected else subprocess.run\nother=start or other\nstart(["git"])'
        self.assertTrue(self.bad(source))

    def test_unrelated_conditional_values_do_not_invent_process_calls(self):
        self.assertEqual(self.bad('start=first if selected else second\nstart(["git"])'), [])
        self.assertEqual(self.bad('import subprocess\nstart=subprocess.run if selected else subprocess.run\nstart(["git"],creationflags=0x08000000)'), [])
        self.assertEqual(self.bad('import subprocess\nresult=subprocess.run(["git"],creationflags=0x08000000) if selected else None'), [])

    def test_quoted_command_line_interpreters_are_not_safe_images(self):
        for image in ('python', 'python3.13', 'PYTHONW3.14.EXE', 'Py.ExE'):
            for leading in ('', '  ', '\t'):
                command = leading+'"'+image+'" job.py'
                for value in (command, command.encode()):
                    for operand in (repr(value), 'args='+repr(value)):
                        source = 'import subprocess\nsubprocess.run('+operand+', creationflags=0x08000000)'
                        with self.subTest(command=command, value=value, operand=operand):
                            self.assertTrue(any(site.interpreter for site in check.python_sites(source)))

    def test_quoted_interpreters_survive_alias_partial_and_default_discovery(self):
        command = repr(' "python3.13" job.py')
        sources = [
            'import subprocess\nstart=subprocess.Popen\nstart('+command+', creationflags=0x08000000)',
            'import functools,subprocess\nstart=functools.partial(subprocess.run,'+command+',creationflags=0x08000000)\nstart()',
            'import subprocess\ndef launch(start=subprocess.run):\n return start('+command+',creationflags=0x08000000)',
            'import subprocess\nsubprocess.run(["git"],executable='+repr(' "pythonw.exe"')+',creationflags=0x08000000)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(any(site.interpreter for site in check.python_sites(source)))

    def test_quoted_explicit_paths_and_later_python_arguments_remain_safe(self):
        for command in ('"./configured/python3.13.exe" job.py',
                        ' "./configured tools/pythonw.exe" job.py',
                        'git show "python3.13"', '"python-helper.exe" job.py'):
            source = 'import subprocess\nsubprocess.run('+repr(command)+',creationflags=0x08000000)'
            with self.subTest(command=command):
                self.assertEqual(self.bad(source), [])

    def test_versioned_pythonw_is_an_interpreter_in_each_receiver(self):
        for name in ('pythonw3.14', 'PYTHONW3.14.EXE'):
            sources = [
                'import subprocess\nsubprocess.run(['+repr(name)+',"job.py"],creationflags=0x08000000)',
                'kernel.CreateProcessW(None,'+repr('"'+name+'" job.py')+',None,None,True,0x08000000,None,None,si,pi)',
            ]
            for source in sources:
                with self.subTest(name=name, source=source):
                    self.assertTrue(any(site.interpreter for site in check.python_sites(source)))
            rust = 'Command::new("'+name+'").creation_flags(0x08000000).spawn();'
            self.assertTrue(any(site.interpreter for site in check.rust_sites(rust)))


    def test_literal_built_interpreter_names_are_not_safe_images(self):
        expressions = ['"pyt" + "hon3.13"', 'b"pyt" + b"hon3.13"',
                       '("p" + "yt") + ("hon" + ".exe")', 'f"python3.13"',
                       'f\'"python3.13" job.py\'']
        for expression in expressions:
            for command in (expression, '['+expression+', "job.py"]'):
                source = 'import subprocess\nsubprocess.run('+command+',creationflags=0x08000000)'
                with self.subTest(command=command):
                    self.assertTrue(any(site.interpreter for site in check.python_sites(source)))

    def test_literal_built_selectors_survive_aliases_defaults_and_native_calls(self):
        expression = '"pyt" + "hon3.13"'
        sources = [
            'import subprocess\ncommand='+expression+'\nsubprocess.run([command],creationflags=0x08000000)',
            'import functools,subprocess\nstart=functools.partial(subprocess.run,['+expression+'],creationflags=0x08000000)\nstart()',
            'import subprocess\ndef launch(start=subprocess.run):\n return start(['+expression+'],creationflags=0x08000000)',
            'import subprocess\nsubprocess.run(["git"],executable='+expression+',creationflags=0x08000000)',
            'kernel.CreateProcessW(None,'+expression+',None,None,True,0x08000000,None,None,si,pi)',
            'kernel.CreateProcessW('+expression+',"tool.exe",None,None,True,0x08000000,None,None,si,pi)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(any(site.interpreter for site in check.python_sites(source)))

    def test_literal_built_safe_images_and_argument_boundaries_are_preserved(self):
        commands = ['["python" + "-helper.exe"]', '[b"python" + b"-helper.exe"]',
                    '[f"python-helper.exe"]', '["./configured/" + "python3.13.exe"]',
                    '["git"] + ["python3.13"]', '["git", "pyt" + "hon3.13"]',
                    '["./configured/python3.13.exe", f"python3.13"]']
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(self.bad('import subprocess\nsubprocess.run('+command+',creationflags=0x08000000)'), [])
        source = 'kernel.CreateProcessW("to"+"ol.exe","python3.13 --label",None,None,True,0x08000000,None,None,si,pi)'
        self.assertFalse(any(site.interpreter for site in check.python_sites(source)))

    def test_literal_analysis_never_evaluates_replacement_fields(self):
        source = ('raise RuntimeError("inspected source must not execute")\nimport subprocess\n'
                  'def materialize():\n raise RuntimeError("replacement field must not execute")\n'
                  'subprocess.run(f"{materialize()}",creationflags=0x08000000)')
        with patch('builtins.eval', side_effect=AssertionError('source evaluation')):
            sites = check.python_sites(source)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0].kind, 'subprocess.run')

    def test_fixed_program_before_formatted_arguments_is_an_interpreter(self):
        expressions = ['f"python3.13 {materialize()}"',
                       'f\'  "pythonw3.14.exe"\t{argument}\'',
                       'f"py.exe {argument!r}"', 'f"python3.13 {argument:>20}"']
        for expression in expressions:
            source = ('raise RuntimeError("inspected source must not execute")\nimport subprocess\n'
                      'def materialize():\n raise RuntimeError("field must not execute")\n'
                      'subprocess.run('+expression+',creationflags=0x08000000)')
            with self.subTest(expression=expression), patch('builtins.eval', side_effect=AssertionError('source evaluation')):
                self.assertTrue(any(site.interpreter for site in check.python_sites(source)))

    def test_formatted_program_prefix_survives_existing_discovery(self):
        expression = 'f"python3.13 {argument}"'
        sources = [
            'import subprocess\ncommand='+expression+'\nsubprocess.run(command,creationflags=0x08000000)',
            'import functools,subprocess\nstart=functools.partial(subprocess.run,'+expression+',creationflags=0x08000000)\nstart()',
            'import subprocess\ndef launch(start=subprocess.run):\n return start('+expression+',creationflags=0x08000000)',
            'import subprocess\nsubprocess.run(["git"],executable='+expression+',creationflags=0x08000000)',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(any(site.interpreter for site in check.python_sites(source)))

    def test_formatted_prefix_requires_a_complete_program_boundary(self):
        expressions = ['f"python{suffix} {argument}"', 'f\'"python3.13{suffix}" {argument}\'',
                       'f\'"python3.13"{suffix}\'', 'f\'"python3.13 {suffix}" argument\'',
                       'f"./tools/python3.13.exe {argument}"',
                       'f\'"./configured tools/python.exe" {argument}\'',
                       'f"python-helper.exe {argument}"', 'f"git show {argument}"']
        for expression in expressions:
            source = 'import subprocess\nsubprocess.run('+expression+',creationflags=0x08000000)'
            with self.subTest(expression=expression):
                self.assertFalse(any(site.interpreter for site in check.python_sites(source)))

    def test_formatted_native_application_keeps_fallback_precedence(self):
        for application in ('f"{configured}"', 'f"tool{suffix}.exe"', 'f"./tools/tool.exe{suffix}"'):
            source = 'kernel.CreateProcessW('+application+',"python3.13 job.py",None,None,True,0x08000000,None,None,si,pi)'
            with self.subTest(application=application):
                self.assertFalse(any(site.interpreter for site in check.python_sites(source)))
        source = 'kernel.CreateProcessW(None,f"python3.13 {argument}",None,None,True,0x08000000,None,None,si,pi)'
        self.assertTrue(any(site.interpreter for site in check.python_sites(source)))

class BuiltinLookupDiscoveryTests(unittest.TestCase):
    FORMS = (
        ('import builtins, subprocess\n', 'builtins.getattr'),
        ('import builtins as helpers, subprocess\n', 'helpers.getattr'),
        ('from builtins import getattr as lookup\nimport subprocess\n', 'lookup'),
        ('from builtins import getattr\nimport subprocess\n', 'getattr'),
        ('import builtins, subprocess\nlookup = builtins.getattr\n', 'lookup'),
    )

    def test_qualified_and_imported_builtin_process_lookups_are_candidates(self):
        for prefix, lookup in self.FORMS:
            for name in ('"run"', 'selected_api'):
                source = prefix + lookup + '(subprocess, ' + name + ')(["git"])\n'
                with self.subTest(source=source):
                    sites = check.python_sites(source)
                    self.assertTrue(any(site.kind == 'dynamic process API' and site.problem for site in sites), sites)
        source = 'import builtins, os\nbuiltins.getattr(os, "system")("authored-command")\n'
        self.assertTrue(any(site.problem for site in check.python_sites(source)))

    def test_qualified_flag_lookups_keep_the_existing_proofs(self):
        for prefix, lookup in self.FORMS:
            source = prefix + 'subprocess.run(["git"], creationflags=' + lookup + '(subprocess, "CREATE_NO_WINDOW", 0))\n'
            with self.subTest(source=source):
                self.assertFalse([site for site in check.python_sites(source) if site.problem])
        self.assertEqual(check.python_sites('import builtins\nbuiltins.getattr(settings, "name")\n'), [])

class ReflectedProcessApiTests(unittest.TestCase):
    FORMS = (
        'import asyncio\ngetattr(asyncio, "create_subprocess_exec")("authored-command")',
        'import asyncio, builtins\nbuiltins.getattr(asyncio, "create_subprocess_shell")("authored-command")',
        'import asyncio as tasks\nfrom builtins import getattr as lookup\nlookup(tasks, "create_subprocess_exec")("authored-command")',
        'import multiprocessing\ngetattr(multiprocessing, "Process")(target=work)',
        'import multiprocessing, builtins\nbuiltins.getattr(multiprocessing, "Pool")()',
        'import concurrent.futures as futures\nfrom builtins import getattr as lookup\nlookup(futures, "ProcessPoolExecutor")()',
        'import multiprocessing as workers\ngetattr(workers, "get_context")("spawn")',
    )
    OPAQUE = (
        'import asyncio\ngetattr(asyncio, selected_api)',
        'import multiprocessing as workers\ngetattr(workers, selected_api)',
        'import concurrent.futures as futures\ngetattr(futures, selected_api)',
    )

    def test_reflected_modeled_apis_are_process_candidates(self):
        for source in (*self.FORMS, *self.OPAQUE,
                       'import multiprocessing as workers\nctx = workers.get_context("spawn")\ngetattr(ctx, "Process")(target=work)',
                       'getattr(native, "CreateProcessW")(*arguments)'):
            with self.subTest(source=source):
                sites = check.python_sites(source)
                self.assertTrue(any(site.kind == 'dynamic process API' and site.problem for site in sites), sites)

    def test_known_non_process_lookups_and_flag_proofs_are_preserved(self):
        sources = (
            'import asyncio\ngetattr(asyncio, "get_running_loop")',
            'import asyncio, builtins\nbuiltins.getattr(asyncio, "TaskGroup")',
            'import multiprocessing\ngetattr(multiprocessing, "cpu_count")',
            'import concurrent.futures as futures\ngetattr(futures, "ThreadPoolExecutor")',
            'import subprocess\nsubprocess.run(["git"], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))',
        )
        for source in sources:
            with self.subTest(source=source):
                self.assertFalse([site for site in check.python_sites(source) if site.problem])

class TypeChangeInventoryTests(unittest.TestCase):
    def test_changed_source_types_are_inspected_in_staged_and_unstaged_ranges(self):
        for name, unsafe in (
                ('launch.py', 'import subprocess\nsubprocess.run(["git"])\n'),
                ('launch.PYW', 'import subprocess\nsubprocess.run(["git"])\n'),
                ('launch.RS', 'fn launch() { Command::new("git").spawn(); }\n')):
            for starts_as_link in (False, True):
                for staged in (False, True):
                    with self.subTest(name=name, starts_as_link=starts_as_link, staged=staged), tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        check.git(root, 'init', '--quiet')
                        check.git(root, 'config', 'core.symlinks', 'true')
                        source = root / name
                        target = root / 'target.txt'
                        target.write_text('// baseline\n' if name.endswith('RS') else '# baseline\n')

                        def link():
                            try:
                                source.symlink_to(target.name)
                            except OSError as error:
                                if getattr(error, 'winerror', None) == 1314:
                                    self.skipTest('symlink creation requires Windows developer mode or privilege')
                                raise

                        if starts_as_link:
                            link()
                        else:
                            source.write_text(target.read_text())
                        check.git(root, 'add', '.')
                        # A real baseline tree and index require no fixture commits.
                        base = check.git(root, 'write-tree').decode().strip()
                        source.unlink()
                        if starts_as_link:
                            source.write_text(unsafe)
                        else:
                            target.write_text(unsafe)
                            # Keep target contents outside the changed range: only
                            # promoting its contents to a source path is new here.
                            check.git(root, 'add', 'target.txt')
                            base = check.git(root, 'write-tree').decode().strip()
                            link()
                        if staged:
                            check.git(root, 'add', name)
                        status = check.git(root, 'diff', '--name-status', base, '--', name)
                        self.assertEqual(status.decode().strip(), 'T\t' + name)
                        with contextlib.redirect_stdout(io.StringIO()):
                            self.assertTrue(check.main(['--root', str(root), '--all']))
                        output = io.StringIO()
                        with contextlib.redirect_stdout(output):
                            failed = check.main(['--root', str(root), '--base', base])
                        self.assertTrue(failed, 'changed source type escaped inspection: '+output.getvalue())
                        self.assertIn(name+':', output.getvalue())
                        # A harmless type replacement remains inspectable; type
                        # changes themselves are not a blanket rejection.
                        (source if starts_as_link else target).write_text(
                            '// harmless\n' if name.endswith('RS') else '# harmless\n')
                        with contextlib.redirect_stdout(io.StringIO()):
                            self.assertFalse(check.main(['--root', str(root), '--base', base]))


class AsyncioSubmoduleTests(unittest.TestCase):
    FORMS = (
        'import asyncio.subprocess\nasyncio.subprocess.create_subprocess_exec("authored-command"{flags})',
        'import asyncio.subprocess as child\nchild.create_subprocess_shell("authored-command"{flags})',
        'from asyncio import subprocess as child\nchild.create_subprocess_exec("authored-command"{flags})',
        'from asyncio.subprocess import create_subprocess_exec as launch\nlaunch("authored-command"{flags})',
        'import asyncio.subprocess as child\nlaunch = child.create_subprocess_shell\nlaunch("authored-command"{flags})',
        'import functools\nimport asyncio.subprocess as child\nlaunch = functools.partial(child.create_subprocess_exec, "authored-command"{flags})\nlaunch()',
    )
    LOOKUPS = (
        'import asyncio.subprocess\ngetattr(asyncio.subprocess, "create_subprocess_exec")("authored-command")',
        'import asyncio.subprocess as child\nimport builtins\nbuiltins.getattr(child, "create_subprocess_shell")("authored-command")',
        'from asyncio import subprocess as child\nfrom builtins import getattr as lookup\nlookup(child, "create_subprocess_exec")("authored-command")',
        'import asyncio.subprocess\ngetattr(asyncio.subprocess, selected_api)',
        'import asyncio.subprocess as child\nimport builtins\nbuiltins.getattr(child, selected_api)',
    )

    def test_submodule_factories_and_aliases_require_windowless_flags(self):
        for template in self.FORMS:
            for flags in ('', ', creationflags=0', ', creationflags=0x08000008', ', creationflags=0x08000010'):
                source = template.format(flags=flags)
                with self.subTest(source=source):
                    self.assertTrue([site for site in check.python_sites(source) if site.problem], source)

    def test_valid_flags_and_non_process_members_keep_their_contract(self):
        for template in self.FORMS:
            source = template.format(flags=', creationflags=0x08000000')
            with self.subTest(source=source):
                sites = check.python_sites(source)
                self.assertTrue(sites, 'a valid process start must still be inventoried')
                self.assertFalse([site for site in sites if site.problem])
        for source in (
                'import asyncio\nasyncio.create_subprocess_exec("authored-command", creationflags=0x08000000)',
                'import asyncio.subprocess as child\ngetattr(child, "PIPE")',
                'import asyncio.subprocess as child\ngetattr(child, "SubprocessStreamProtocol")',
                'import authored_library as child\nchild.create_subprocess_exec("authored-command")'):
            with self.subTest(source=source):
                self.assertFalse([site for site in check.python_sites(source) if site.problem])

class AsyncioCommandKeywordTests(unittest.TestCase):
    FORMS = (
        'import asyncio\nasyncio.create_subprocess_exec(program={program}, creationflags=0x08000000)',
        'import asyncio\nasyncio.create_subprocess_shell(cmd={program}, creationflags=0x08000000)',
        'import asyncio.subprocess as child\nchild.create_subprocess_exec(program={program}, creationflags=0x08000000)',
        'from asyncio import subprocess as child\nchild.create_subprocess_shell(cmd={program}, creationflags=0x08000000)',
        'from asyncio import create_subprocess_exec as launch\nlaunch(program={program}, creationflags=0x08000000)',
        'from asyncio.subprocess import create_subprocess_shell as launch\nlaunch(cmd={program}, creationflags=0x08000000)',
        'import asyncio\nlaunch = asyncio.create_subprocess_exec\nlaunch(program={program}, creationflags=0x08000000)',
        'import asyncio\nimport functools\nlaunch = functools.partial(asyncio.create_subprocess_shell, cmd={program}, creationflags=0x08000000)\nlaunch()',
        'from asyncio.subprocess import create_subprocess_exec as child\nimport functools\nlaunch = functools.partial(child, program={program}, creationflags=0x08000000)\nlaunch()',
        'import asyncio\nasyncio.create_subprocess_exec(**{{"program": {program}, **{{"creationflags": 0x08000000}}}})',
        'import asyncio\nprogram = {program}\nasyncio.create_subprocess_exec(program=program, creationflags=0x08000000)',
        'import asyncio\ncommand = {program}\nasyncio.create_subprocess_shell(**{{"cmd": command}}, creationflags=0x08000000)',
    )

    def test_command_keywords_expose_bare_interpreter_selectors(self):
        for template in self.FORMS:
            for program in ('python3.13', 'PYTHONW.EXE', 'py.exe'):
                source = template.format(program=repr(program))
                with self.subTest(source=source):
                    sites = check.python_sites(source)
                    self.assertTrue(any(site.interpreter and site.problem and 'bare Python selector' in site.problem
                                        for site in sites), source)

    def test_explicit_images_and_partial_keyword_overrides_keep_their_contract(self):
        for template in self.FORMS:
            for program in ('sys.executable', repr('./configured/python.exe')):
                source = 'import sys\n' + template.format(program=program)
                with self.subTest(source=source):
                    sites = check.python_sites(source)
                    self.assertTrue(sites)
                    self.assertFalse([site for site in sites if site.problem or site.interpreter])
        for module in ('asyncio', 'asyncio.subprocess'):
            for factory, keyword in (('create_subprocess_exec', 'program'), ('create_subprocess_shell', 'cmd')):
                prefix = ('import sys\nimport functools\nimport ' + module + ' as child\n')
                for initial, override, unsafe in (('sys.executable', repr('python3.13'), True),
                                                  (repr('python3.13'), 'sys.executable', False)):
                    source = (prefix + 'launch = functools.partial(child.' + factory + ', ' + keyword + '=' + initial +
                              ', creationflags=0x08000000)\nlaunch(' + keyword + '=' + override + ')')
                    with self.subTest(source=source):
                        sites = check.python_sites(source)
                        self.assertEqual(unsafe, any(site.interpreter for site in sites), source)
                        self.assertEqual(unsafe, any(site.problem for site in sites), source)
        for source in (
                'import authored_library\nauthored_library.create_subprocess_exec(program="python3.13")',
                'import subprocess\nsubprocess.run(args=["authored-command"], creationflags=0x08000000)',
                'import asyncio\nasyncio.create_subprocess_exec("authored-command", creationflags=0x08000000)'):
            with self.subTest(source=source):
                self.assertFalse([site for site in check.python_sites(source) if site.problem or site.interpreter])

if __name__ == '__main__':
    unittest.main(verbosity=2)

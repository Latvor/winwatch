"""Qualify additive review batches without starting a child process.

All data is authored and lives in temporary directories.
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('review_batch_subject', ROOT/'tools/process_start_check.py')
subject = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = subject
spec.loader.exec_module(subject)


class ReviewBatches(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root/'tools').mkdir()

    def write(self, name, value):
        path = self.root/'tools'/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding='utf-8')
        return path

    def reviews(self):
        loader = getattr(subject, 'load_reviews', None)
        self.assertTrue(callable(loader), 'the merge and maintained readers need one shared review loader')
        return loader(self.root)

    def specimen(self):
        text = "import subprocess\nsubprocess.run(['git'], **options)\n"
        (self.root/'sample.py').write_text(text, encoding='utf-8')
        row = {'path':'sample.py', 'line':2, 'kind':'subprocess.run',
               'sha256':subject.digest(text), 'reason':'Authored reader-only proof fixture.',
               'evidence':[{'path':'sample.py', 'sha256':subject.digest(text)}]}
        return text, row

    def test_missing_review_locations_are_empty(self):
        self.assertEqual(self.reviews(), [])

    def test_existing_legacy_array_is_preserved(self):
        path = self.write('process_start_reviews.json', [{'label':'legacy'}])
        before = path.read_bytes()
        self.assertEqual(self.reviews(), [{'label':'legacy'}])
        self.assertEqual(path.read_bytes(), before)

    def test_batches_follow_legacy_in_filename_order(self):
        self.write('process_start_reviews.json', [{'label':'legacy'}])
        self.write('process_start_reviews/z.json', [{'label':'last'}])
        self.write('process_start_reviews/a.json', [{'label':'first'}, {'label':'second'}])
        self.write('process_start_reviews/ignored.txt', [{'label':'ignored'}])
        self.assertEqual([r['label'] for r in self.reviews()], ['legacy','first','second','last'])

    def test_a_batch_can_supply_exact_constructor_evidence(self):
        text, row = self.specimen()
        self.write('process_start_reviews/constructor.json', [row])
        site = next(iter(subject.inspect('sample.py', text)))
        self.assertTrue(site.problem)
        self.assertTrue(subject.review_covers(self.root, 'sample.py', text, site, self.reviews()))
        (self.root/'sample.py').write_text(text+'# changed source\n', encoding='utf-8')
        self.assertFalse(subject.review_covers(self.root, 'sample.py', text+'# changed source\n', site, self.reviews()))

    def test_stale_legacy_evidence_does_not_hide_a_valid_batch(self):
        text, row = self.specimen()
        self.write('process_start_reviews.json', [{**row, 'sha256':'0'*64}])
        self.write('process_start_reviews/constructor.json', [row])
        self.assertTrue(subject.review_covers(self.root, 'sample.py', text,
                        next(iter(subject.inspect('sample.py', text))), self.reviews()))

    def test_malformed_or_non_array_batches_fail_instead_of_disappearing(self):
        for value in ({'label':'object'}, ['not a record'], None):
            with self.subTest(value=value):
                self.write('process_start_reviews/invalid.json', value)
                with self.assertRaises(ValueError):
                    self.reviews()

    def test_invalid_json_fails(self):
        path = self.write('process_start_reviews/invalid.json', [])
        path.write_text('{', encoding='utf-8')
        with self.assertRaises(ValueError):
            self.reviews()

    def test_changed_source_entrypoint_uses_the_additive_reader(self):
        _, row = self.specimen()
        self.write('process_start_reviews/constructor.json', [row])
        def tracked(root, *args):
            self.assertEqual(root, self.root)
            self.assertEqual(args, ('ls-files', '-z'))
            return b'sample.py\0'
        with patch.object(subject, 'git', side_effect=tracked), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(subject.main(['--all', '--root', str(self.root)]), 0)

    def test_actual_git_executor_preserves_no_window_and_complete_options(self):
        for present in (False, True):
            with self.subTest(present=present):
                original = getattr(subject.subprocess, 'CREATE_NO_WINDOW', None)
                had = hasattr(subject.subprocess, 'CREATE_NO_WINDOW')
                try:
                    if present:
                        subject.subprocess.CREATE_NO_WINDOW = 0x08000000
                    elif had:
                        del subject.subprocess.CREATE_NO_WINDOW
                    run = Mock(return_value=subprocess.CompletedProcess([], 0, b'authored output', b''))
                    with patch.object(subject.subprocess, 'run', run):
                        self.assertEqual(subject.git(self.root, 'status', '--porcelain'), b'authored output')
                    self.assertEqual(run.call_args.args, (['git','-C',str(self.root),'status','--porcelain'],))
                    self.assertEqual(run.call_args.kwargs, {'check':True, 'stdout':subprocess.PIPE,
                        'stderr':subprocess.PIPE, 'timeout':60, 'creationflags':0x08000000 if present else 0})
                finally:
                    if had:
                        subject.subprocess.CREATE_NO_WINDOW = original
                    elif hasattr(subject.subprocess, 'CREATE_NO_WINDOW'):
                        del subject.subprocess.CREATE_NO_WINDOW


if __name__ == '__main__':
    unittest.main(verbosity=2)

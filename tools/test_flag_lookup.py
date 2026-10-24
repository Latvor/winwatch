"""Qualify builtin flag lookups without executing any inspected program.

A replacement getattr can return zero or forbidden flags. Only stable builtin
bindings and the current subprocess attribute may prove a windowless launch.
"""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('process_start_check', Path(__file__).with_name('process_start_check.py'))
check = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = check
spec.loader.exec_module(check)


class FlagLookupTests(unittest.TestCase):
    launch = 'subprocess.run(["git"],creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))'

    def problems(self, source):
        return [site for site in check.python_sites(source) if site.problem]

    def test_rebound_getattr_does_not_prove_creation_flags(self):
        bindings = [
            'getattr=lambda *args: 0',
            'def getattr(*args):\n return 0',
            'from replacement import getattr',
            'getattr=read_flags',
            'for getattr in helpers:\n pass',
            'with provider() as getattr:\n pass',
            'del getattr',
        ]
        for binding in bindings:
            source = 'import subprocess\n' + binding + '\n' + self.launch
            with self.subTest(binding=binding):
                self.assertTrue(self.problems(source))

    def test_parameter_defaults_do_not_pin_a_callers_lookup(self):
        for parameter in ('getattr', 'getattr=getattr'):
            source = 'import subprocess\ndef launch(' + parameter + '):\n return ' + self.launch
            with self.subTest(parameter=parameter):
                self.assertTrue(self.problems(source))

    def test_lookup_reads_the_current_flag_attribute(self):
        for binding in ('subprocess.CREATE_NO_WINDOW=0',
                        'subprocess.CREATE_NO_WINDOW|=8',
                        'sp=subprocess\nsp.CREATE_NO_WINDOW=0',
                        'del subprocess.CREATE_NO_WINDOW'):
            source = 'import subprocess\n' + binding + '\n' + self.launch
            with self.subTest(binding=binding):
                self.assertTrue(self.problems(source))

    def test_forbidden_attribute_value_cannot_be_reviewed_away(self):
        source = 'import subprocess\nsubprocess.CREATE_NO_WINDOW=0x08000008\n' + self.launch
        sites = check.python_sites(source)
        self.assertEqual(len(sites), 1)
        self.assertIn('defeats windowless launch', sites[0].problem or '')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proof = root / 'proof.txt'
            proof.write_text('Authored lookup evidence.')
            review = dict(path='launch.py', line=sites[0].line, kind=sites[0].kind,
                          sha256=check.digest(source), reason='Authored exact review.',
                          evidence=[dict(path='proof.txt', sha256=check.digest(proof.read_text()))])
            self.assertFalse(check.review_covers(root, 'launch.py', source, sites[0], [review]))

    def test_explicit_builtin_aliases_keep_valid_lookup_proof(self):
        prefixes = [('', 'getattr'), ('lookup=getattr', 'lookup'),
                    ('from builtins import getattr as read_flags', 'read_flags'),
                    ('import builtins as standard', 'standard.getattr')]
        for binding, lookup in prefixes:
            source = ('import subprocess\n' + binding + '\nsubprocess.run(["git"],creationflags='
                      + lookup + '(subprocess,"CREATE_NO_WINDOW",0))')
            with self.subTest(binding=binding):
                self.assertEqual(self.problems(source), [])

    def test_wildcard_or_builtin_module_mutation_loses_proof(self):
        for binding in ('from replacement import *',
                        'import builtins\nbuiltins.getattr=read_flags'):
            with self.subTest(binding=binding):
                self.assertTrue(self.problems('import subprocess\n' + binding + '\n' + self.launch))

    def test_native_flag_slot_uses_the_same_lookup_proof(self):
        source = ('import subprocess\ngetattr=lambda *args: 0\n'
                  'kernel.CreateProcessW(None,command,None,None,True,'
                  'getattr(subprocess,"CREATE_NO_WINDOW",0),None,None,si,pi)')
        self.assertTrue(self.problems(source))

    def test_source_and_lookup_functions_are_never_executed(self):
        source = ('raise RuntimeError("source must not execute")\nimport subprocess\n'
                  'def getattr(*args):\n raise RuntimeError("lookup must not execute")\n' + self.launch)
        with patch('builtins.eval', side_effect=AssertionError('source evaluation')):
            self.assertTrue(self.problems(source))


if __name__ == '__main__':
    unittest.main(verbosity=2)

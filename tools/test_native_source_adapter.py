"""Bounded protocol/error controls; no native program or inspected code runs."""
from pathlib import Path
import struct
import subprocess
import unittest
from unittest.mock import patch

import process_start_check as check


def response(length, *spans):
    return (check.RUST_RESPONSE + struct.pack('<QQ', length, len(spans))
            + b''.join(struct.pack('<QQB', *span) for span in spans))


class NativeSourceAdapterTests(unittest.TestCase):
    def test_source_spelling_and_character_offsets_survive_receiving(self):
        source = 'é "λ\\n"'
        self.assertEqual(check.rust_token_spans(source, response(len(source), (0, 1, 0), (2, 7, 1))),
                         [('é', 0, 'é'), ('<string>', 2, '"λ\\n"')])

    def test_unicode_classification_uses_actual_cpython_and_explicit_checkout_provider(self):
        source = 'Aé\u0301\u0661\u00b2\x1c\ud800'
        completed = subprocess.CompletedProcess([], 0, response(len(source)))
        with patch.object(check.subprocess, 'run', return_value=completed) as run:
            check.rust_tokens(source)
        args, options = run.call_args
        executable, = args[0]
        self.assertEqual(Path(executable).parent, Path(check.__file__).resolve().parents[1] / 'target/source-lexer/release')
        self.assertEqual(Path(executable).stem, 'winwatch-source-lexer')
        self.assertEqual(options['timeout'], 60)
        self.assertTrue(options['check'])
        self.assertEqual(options['creationflags'], getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.assertNotIn('shell', options)
        data = options['input']
        self.assertEqual(data[:8], check.RUST_REQUEST)
        self.assertEqual(struct.unpack_from('<Q', data, 8), (len(source),))
        units = [struct.unpack_from('<IB', data, 16 + index * 5) for index in range(len(source))]
        self.assertEqual(units, [(65, 2), (233, 2), (769, 0), (1633, 6), (178, 2), (28, 1), (55296, 0)])

    def test_partial_foreign_and_extra_responses_refuse(self):
        good = response(1, (0, 1, 0))
        malformed = [b'', good[:23], good[:-1], good + b'extra', b'FOREIGN!' + good[8:],
                     response(2, (0, 1, 0)), response(1, (0, 1, 0), (0, 1, 0))]
        for data in malformed:
            with self.subTest(data=data), self.assertRaises(ValueError):
                check.rust_token_spans('a', data)

    def test_reversed_overlapping_empty_and_invalid_marker_spans_refuse(self):
        for spans in [((1, 1, 0),), ((1, 0, 0),), ((0, 4, 0),), ((0, 1, 2),),
                      ((1, 2, 0), (0, 1, 0)), ((0, 2, 0), (1, 3, 0))]:
            with self.subTest(spans=spans), self.assertRaises(ValueError):
                check.rust_token_spans('abc', response(3, *spans))

    def test_absent_or_timed_out_provider_refuses_without_fallback(self):
        for error in (FileNotFoundError('not built'), subprocess.TimeoutExpired(['lexer'], 60)):
            with self.subTest(error=error), patch.object(check.subprocess, 'run', side_effect=error), self.assertRaisesRegex(ValueError, 'cannot run source-built'):
                check.rust_tokens('Command::new("python")')

    def test_native_source_refusals_keep_their_original_diagnostic(self):
        for message in ('unclosed Rust block comment', 'unclosed Rust raw string'):
            error = subprocess.CalledProcessError(1, ['lexer'], stderr=(message + '\n').encode())
            with self.subTest(message=message), patch.object(check.subprocess, 'run', side_effect=error), self.assertRaisesRegex(ValueError, '^' + message + '$'):
                check.rust_tokens('source')

    def test_protocol_or_io_failure_never_becomes_success(self):
        error = subprocess.CalledProcessError(2, ['lexer'], output=b'partial', stderr=b'invalid input')
        with patch.object(check.subprocess, 'run', side_effect=error), self.assertRaisesRegex(ValueError, 'failed \\(2\\)'):
            check.rust_tokens('source')


if __name__ == '__main__':
    unittest.main(verbosity=2)

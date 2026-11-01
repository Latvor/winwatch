"""Native parity against retained behavior and authored adverse source inputs.

Build the normal package's winwatch-source-lexer binary in release mode first.
The regex below is the retained pre-migration oracle, used only by tests.
"""
from dataclasses import asdict
import json
from pathlib import Path
import random
import re
import unittest
from unittest.mock import patch

import process_start_check as check


REFERENCE_TOKEN = re.compile(r'''(?P<space>\s+)|(?P<line>//[^\n]*)|(?P<block>/\*)|(?P<raw>(?:br|cr|r)(?P<hash>\#*)")|(?P<string>b?"(?:\\.|[^"\\])*")|(?P<char>'(?:\\.|[^'\\])')|(?P<word>[A-Za-z_]\w*|0x[\da-fA-F_]+|\d[\d_]*)|(?P<punct>::|->|.)''', re.S)


def reference_tokens(text):
    out, offset = [], 0
    while offset < len(text):
        match = REFERENCE_TOKEN.match(text, offset)
        if not match:
            raise ValueError('cannot tokenize Rust source')
        kind, value, start = match.lastgroup, match.group(), offset
        offset = match.end()
        if kind == 'block':
            depth = 1
            while depth:
                end = re.search(r'/\*|\*/', text[offset:])
                if not end:
                    raise ValueError('unclosed Rust block comment')
                depth += 1 if end.group() == '/*' else -1
                offset += end.end()
            continue
        if kind == 'raw':
            end = text.find('"' + match.group('hash'), offset)
            if end < 0:
                raise ValueError('unclosed Rust raw string')
            offset = end + 1 + len(match.group('hash'))
            out.append(('<string>', start, text[start:offset]))
        elif kind in ('string', 'char'):
            out.append(('<string>', start, value))
        elif kind not in ('space', 'line'):
            out.append((value, start, value))
    return out


class NativeSourceLexerTests(unittest.TestCase):
    def compare(self, source):
        try:
            expected = reference_tokens(source)
        except ValueError as error:
            with self.assertRaises(ValueError) as actual:
                check.rust_tokens(source)
            self.assertEqual(str(actual.exception), str(error))
        else:
            self.assertEqual(check.rust_tokens(source), expected)

    def test_retained_authored_tokens_and_downstream_sites(self):
        path = Path(__file__).with_name('fixtures') / 'native_source_lexer.json'
        for row in json.loads(path.read_text(encoding='utf-8')):
            with self.subTest(name=row['name']):
                if row.get('error'):
                    with self.assertRaises(ValueError) as actual:
                        check.rust_tokens(row['source'])
                    self.assertEqual(str(actual.exception), row['error'])
                else:
                    tokens = check.rust_tokens(row['source'])
                    self.assertEqual([list(token) for token in tokens], row['tokens'])
                    with patch.object(check, 'rust_tokens', return_value=tokens):
                        self.assertEqual([asdict(site) for site in check.rust_sites(row['source'])], row['sites'])

    def test_unicode_classes_offsets_and_numeric_boundaries(self):
        for character in ('é', '\u0301', '\u0345', '\u0661', '\u00b2', '\u2167',
                          '\u200c', '\u00a0', '\x1c', '\u2028', '\U0001d7ce', '\ud800'):
            for source in ('a' + character + 'b', '0x' + character + '_F', character + '1_2'):
                with self.subTest(source=source):
                    self.compare(source)

    def test_nested_comments_raw_hashes_quotes_and_unfinished_literals(self):
        sources = ['/* outer /* inner */ end */x', '/*/', '/**/', '/***/',
                   'r##"x"#y"###z', 'br"raw"', 'cr###"text"###', 'r###"unfinished',
                   'b"unfinished', '"unfinished', '"escaped\\"quote"',
                   "'a' '\\n' 'lifetime 'x'", "'\\'", "'\n'", '0x_F 0x 0XAF 123__a -> ::']
        for source in sources:
            with self.subTest(source=source):
                self.compare(source)

    def test_seeded_mixed_lexical_inputs(self):
        rng = random.Random(81284)
        atoms = ['a', 'Command', '::', '->', ' ', '\n', '\r', '0x', '2', '_', 'é', '\u0661',
                 '"', '\\', "'", '/*', '*/', '//', 'r#', 'br', 'cr', '#', '(', ')', ',']
        for index in range(128):
            source = ''.join(rng.choice(atoms) for _ in range(rng.randrange(0, 30)))
            with self.subTest(index=index, source=source):
                self.compare(source)


if __name__ == '__main__':
    unittest.main(verbosity=2)

"""Inspect tracked Rust launch paths without executing the inspected code."""
from pathlib import Path
import sys

import process_start_check as check


def main():
    root = Path(__file__).resolve().parents[1]
    paths = check.git(root, 'ls-files', '-z', '--', 'src', 'examples').decode().split('\0')
    reviews = check.load_reviews(root)
    bad, count = [], 0
    for path in paths:
        if check.source_language(path) != 'rust':
            continue
        text = (root / path).read_text(encoding='utf-8-sig')
        for site in check.inspect(path, text):
            count += 1
            if site.problem and not check.review_covers(root, path, text, site, reviews):
                bad.append(f'{path}:{site.line} {site.kind}: {site.problem}')
    for failure in bad:
        print(failure)
    print(f'background starts: {count} inspected; {len(bad)} unresolved')
    return bool(bad)


if __name__ == '__main__':
    sys.exit(main())

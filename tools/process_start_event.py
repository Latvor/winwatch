"""Select the source range received by the process-starts GitHub workflow."""
import argparse
import json
import os
from pathlib import Path
import re

import process_start_check as check


def revision(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{40}|[0-9a-fA-F]{64}', value):
        raise ValueError('event base must be a complete Git object ID')
    return value


def selection(name, payload, ref):
    if name == 'pull_request':
        return ['--base', revision(payload['pull_request']['base']['sha'])]
    if name == 'merge_group':
        return ['--base', revision(payload['merge_group']['base_sha'])]
    if name == 'push':
        default = payload.get('repository', {}).get('default_branch') or 'main'
        if ref != 'refs/heads/' + default:
            return ['--base', 'origin/' + default]
        before = revision(payload.get('before'))
        # Checkout already points origin/main at the received head. The event's
        # previous head is the range boundary for a direct main publication.
        # A tree base keeps rewinds from being reduced to a merge base with HEAD.
        return ['--all'] if set(before) == {'0'} else ['--base', before + '^{tree}']
    raise ValueError('unsupported process-starts workflow event')


def main(argv=None, environ=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    try:
        payload = json.loads(Path(environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8-sig'))
        selected = selection(environ['GITHUB_EVENT_NAME'], payload, environ['GITHUB_REF'])
    except (KeyError, TypeError, ValueError, OSError) as error:
        print(f'process-starts: cannot select receiving range: {error}')
        return 2
    return int(check.main(['--root', str(args.root), *selected]))


if __name__ == '__main__':
    raise SystemExit(main())

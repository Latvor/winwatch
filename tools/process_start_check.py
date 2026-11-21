"""Fail a merge check for unreviewed Python/Rust process starts in changed files.

Uses only the standard library; never imports or executes the inspected code.
Run with --base <commit> before merging. --all audits all tracked source files.
Delegated/conditional launches need an exact source and evidence review in
tools/process_start_reviews.json or tools/process_start_reviews/*.json.
A source edit invalidates that review.
"""
import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

NO_WINDOW = 0x08000000
FORBIDDEN = 0x18
FLAGS = {'CREATE_NO_WINDOW': NO_WINDOW, 'DETACHED_PROCESS': 8,
         'CREATE_NEW_CONSOLE': 16, 'CREATE_NEW_PROCESS_GROUP': 0x200,
         'BELOW_NORMAL_PRIORITY_CLASS': 0x4000, 'CREATE_BREAKAWAY_FROM_JOB': 0x1000000}
PY_STARTS = {'run', 'Popen', 'call', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'}
OS_STARTS = {'system', 'popen', 'startfile', 'posix_spawn', 'posix_spawnp'}
INTERPRETER = re.compile(r'^(?:pythonw?(?:\d+(?:\.\d+)*)?|pyw?)(?:\.exe)?(?:\s|$)', re.I)


def native_layout(name):
    """Application, fallback command line and creation flags in Win32 calls."""
    name = name[:-1] if name.endswith(('A', 'W')) else name
    return {'CreateProcess': (0, 1, 5),
            'CreateProcessAsUser': (1, 2, 6),
            'CreateProcessWithLogon': (4, 5, 6),
            'CreateProcessWithToken': (2, 3, 4)}.get(name)


def native_interpreter(value):
    # A NULL application name selects the first command-line token, including
    # a quoted token. Byte-string FFI literals can include a terminating NUL.
    value = value.split('\0', 1)[0].lstrip()
    if value.startswith('"'):
        closing = value.find('"', 1)
        value = value[1:closing] if closing >= 0 else value
    else:
        value = value.split(None, 1)[0] if value else ''
    return bool(INTERPRETER.fullmatch(value))


@dataclass(frozen=True)
class Site:
    line: int
    kind: str
    problem: str | None
    interpreter: bool = False


def digest(text):
    return hashlib.sha256(text.replace('\r\n', '\n').encode()).hexdigest()


def parse_review_batch(text, name):
    batch = json.loads(text)
    if not isinstance(batch, list) or any(not isinstance(row, dict) for row in batch):
        raise ValueError(f'{name}: process-start reviews must be an array of objects')
    return batch


def load_reviews(root):
    """Read the legacy array followed by independent, sorted evidence batches."""
    legacy = root / 'tools/process_start_reviews.json'
    directory = root / 'tools/process_start_reviews'
    paths = [legacy] if legacy.exists() else []
    if directory.exists():
        if not directory.is_dir():
            raise ValueError('process_start_reviews must be a directory')
        paths.extend(path for path in sorted(directory.iterdir(), key=lambda p: p.name)
                     if path.is_file() and path.suffix == '.json')
    reviews = []
    for path in paths:
        reviews.extend(parse_review_batch(path.read_text(encoding='utf-8-sig'), path.name))
    return reviews


def changed_review_sources(root, base):
    """Revisit sources when a previous review batch or its link inputs change."""
    changed = set(git(root, 'diff', '--name-only', '-z', '--no-renames', base, '--').decode().split('\0'))
    changed.discard('')
    if not changed:
        return []
    # Git metadata reconstructs the old namespace even after targets disappear.
    # Reading the current filesystem here would substitute new proof for old.
    entries = {}
    for entry in git(root, 'ls-tree', '-r', '-t', '-z', base, '--').decode().split('\0'):
        if not entry:
            continue
        metadata, separator, path = entry.partition('\t')
        if not separator:
            raise ValueError('previous review inventory lacks a Git path')
        entries[path] = tuple(metadata.split())
    spellings = {}
    for path in entries:
        spellings.setdefault(Path(path), []).append(path)
    blobs = {}

    def blob(object_id):
        if object_id not in blobs:
            blobs[object_id] = git(root, 'cat-file', 'blob', object_id)
        return blobs[object_id]

    def resolve(logical):
        pending, resolved = list(reversed(logical.split('/'))), []
        dependencies, links = set(), 0
        while pending:
            part = pending.pop()
            if part in ('', '.'):
                continue
            if part == '..':
                if not resolved:
                    raise ValueError('previous review link escapes the Git tree')
                resolved.pop()
                continue
            matches = spellings.get(Path('/'.join([*resolved, part])), [])
            if len(matches) > 1:
                raise ValueError('previous review path has ambiguous native spelling')
            if not matches:
                if links:
                    raise ValueError('previous review link target is not tracked')
                return None
            path, = matches
            dependencies.add(path)
            entry = entries[path]
            mode, kind, object_id = entry
            if mode == '120000':
                links += 1
                if links > 40:
                    raise ValueError('previous review link exceeds 40 hops')
                raw = blob(object_id).decode()
                target = Path(raw)
                if not raw or '\0' in raw or target.anchor:
                    raise ValueError('previous review link must be relative to the Git tree')
                pending.extend(reversed(target.parts))
                continue
            resolved = path.split('/')
            if pending and kind != 'tree':
                raise ValueError('previous review path crosses a non-directory')
        path = '/'.join(resolved)
        entry = entries[path] if path else ('040000', 'tree', None)
        return entry, path, dependencies

    legacy, directory = 'tools/process_start_reviews.json', 'tools/process_start_reviews'
    batches = [legacy]
    location = resolve(directory)
    if location is not None:
        entry, target, _ = location
        if entry[1] != 'tree':
            raise ValueError('previous review namespace is not a directory')
        batches.extend(directory + '/' + path.rpartition('/')[2] for path, entry in entries.items()
                       if path.rpartition('/')[0] == target and Path(path).suffix == '.json' and
                       entry[0] in ('100644', '100755', '120000'))
    paths = []
    for logical in batches:
        location = resolve(logical)
        if location is None:
            continue
        (mode, kind, object_id), _, dependencies = location
        if mode not in ('100644', '100755') or kind != 'blob':
            if logical == legacy:
                raise ValueError('previous legacy review batch is not a regular file')
            continue
        if dependencies.isdisjoint(changed):
            continue
        batch = parse_review_batch(blob(object_id).decode('utf-8-sig'), logical)
        paths.extend(review['path'] for review in batch if isinstance(review.get('path'), str))
    return paths


def git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=60,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return result.stdout


def literal_command_text(node):
    """Read text built entirely from literals; never evaluate inspected code."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value
    if isinstance(node, ast.JoinedStr) and all(
            isinstance(value, ast.Constant) and isinstance(value.value, str)
            for value in node.values):
        return ''.join(value.value for value in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = literal_command_text(node.left), literal_command_text(node.right)
        if isinstance(left, (str, bytes)) and type(left) is type(right):
            return left + right
    return None


def command_prefix_text(node):
    """Read a fixed program before formatted arguments, without formatting them."""
    literal = literal_command_text(node)
    if literal is not None or not isinstance(node, ast.JoinedStr):
        return literal
    pieces = []
    for value in node.values:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            break
        pieces.append(value.value)
    prefix = ''.join(pieces)
    return prefix if has_complete_program(prefix) else None


def has_complete_program(text):
    if isinstance(text, bytes):
        text = text.decode('utf-8', errors='replace')
    if not text:
        return False
    program = text.lstrip()
    if program.startswith('"'):
        closing = program.find('"', 1)
        suffix = program[closing + 1:] if closing >= 0 else ''
        return bool(suffix and suffix[0].isspace())
    return any(character.isspace() for character in program)


def process_api(target):
    """Recognize the process APIs shared by direct and reflected discovery."""
    module, _, leaf = target.rpartition('.')
    return (module == 'subprocess' and leaf in PY_STARTS or
            module == 'os' and (leaf in OS_STARTS or leaf.startswith(('spawn', 'exec'))) or
            module in ('asyncio', 'asyncio.subprocess') and leaf.startswith('create_subprocess_') or
            module == 'multiprocessing' and leaf in ('Process', 'Pool', 'get_context') or
            module == 'concurrent.futures' and leaf == 'ProcessPoolExecutor' or
            leaf.startswith(('CreateProcess', 'ShellExecute', 'WinExec')))


def python_sites(text):
    tree = ast.parse(text)
    imports, assignments, parameter_defaults = {}, {}, {}
    attribute_assignments = []
    mutated_objects = set()

    def invalidate_object(node):
        while isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
            mutated_objects.add(ast.unparse(node))
            if isinstance(node, ast.Name):
                break
            node = node.value

    def bind(target, value=None):
        if target is None:
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for item, assigned in zip(target.elts, value.elts):
                    bind(item, assigned)
            else:
                for item in target.elts:
                    bind(item)
        elif isinstance(target, ast.Starred):
            bind(target.value)
        else:
            assignments.setdefault(ast.unparse(target), []).append(value)
            if isinstance(target, ast.Attribute):
                attribute_assignments.append((target, value))
            elif isinstance(target, ast.Subscript):
                invalidate_object(target.value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split('.')[0]
                target = alias.name if alias.asname else name
                imports.setdefault(name, set()).add(target)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imports.setdefault(alias.asname or alias.name, set()).add(
                    '.' * node.level + (node.module + '.' if node.module else '') + alias.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                bind(target, node.value)
        elif isinstance(node, ast.NamedExpr):
            bind(node.target, node.value)
        elif isinstance(node, ast.AugAssign):
            bind(node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            bind(node.target)
        elif isinstance(node, ast.withitem):
            bind(node.optional_vars)
        elif isinstance(node, ast.arg):
            assignments.setdefault(node.arg, []).append(None)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assignments.setdefault(node.name, []).append(None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            assignments.setdefault(node.name, []).append(None)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            assignments.setdefault(node.name, []).append(None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            assignments.setdefault(node.rest, []).append(None)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                bind(target)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
              node.func.attr in {'append', 'extend', 'insert', 'clear', 'pop', 'remove', 'sort',
                                 'reverse', 'update', 'setdefault', 'popitem', '__setitem__',
                                 '__delitem__', '__iadd__', '__imul__'}):
            invalidate_object(node.func.value)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            positional = node.args.posonlyargs + node.args.args
            defaults = list(zip(positional[len(positional)-len(node.args.defaults):], node.args.defaults))
            defaults += list(zip(node.args.kwonlyargs, node.args.kw_defaults))
            for argument, default in defaults:
                if default is not None:
                    parameter_defaults.setdefault(argument.arg, []).append(default)
                    assignments.setdefault(argument.arg, []).append(default)

    # A write through an alias also changes the original container. Keep process
    # discovery intact, but do not use its original contents as automatic proof.
    while True:
        previous = len(mutated_objects)
        for name, values in assignments.items():
            for value in values:
                if isinstance(value, (ast.Name, ast.Attribute)):
                    if ast.unparse(value) in mutated_objects:
                        mutated_objects.add(name)
                    if name in mutated_objects:
                        invalidate_object(value)
        if len(mutated_objects) == previous:
            break

    def has_first_argument(node, seen=()):
        if isinstance(node, (ast.List, ast.Tuple)):
            return any(not isinstance(item, ast.Starred) for item in expanded_arguments(node.elts))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return has_first_argument(node.left, seen) or has_first_argument(node.right, seen)
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return False
        name = ast.unparse(node)
        values = assignments.get(name, ())
        return (name not in seen and name not in mutated_objects and bool(values)
                and all(has_first_argument(value, (*seen, name)) for value in values))

    def contributing_parts(node, seen):
        if has_first_argument(node.left, seen) or has_complete_program(command_prefix_text(node.left)):
            return (node.left,)
        return (node.left, node.right)

    def mutable_input(node, *, command=False, exclude=()):
        def changed(node, seen, argv):
            if node is None or node in exclude:
                return False
            if argv and isinstance(node, (ast.List, ast.Tuple)):
                return any(changed(item, seen, isinstance(item, ast.Starred)) for item in
                           argument_candidates(expanded_arguments(node.elts), 0))
            if argv and isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                return any(changed(part, seen, True) for part in contributing_parts(node, seen))
            if argv and isinstance(node, ast.Starred):
                return changed(node.value, seen, True)
            if argv and isinstance(node, ast.IfExp):
                return (changed(node.test, seen, False) or changed(node.body, seen, True)
                        or changed(node.orelse, seen, True))
            if argv and isinstance(node, ast.BoolOp):
                return any(changed(value, seen, True) for value in node.values)
            if isinstance(node, (ast.Name, ast.Attribute)):
                name = ast.unparse(node)
                if name in mutated_objects:
                    return True
                if name in seen:
                    return False
                if any(changed(value, (*seen, name), argv) for value in assignments.get(name, [])):
                    return True
            # A subscript, call, or other scalar expression can use any of its
            # operands to supply the selected image.
            return any(changed(child, seen, False) for child in ast.iter_child_nodes(node))

        return changed(node, (), command)

    def expanded_arguments(args):
        # Only literal sequences have a statically fixed length. Keep unknown
        # * expansions as markers, rather than guessing subsequent positions.
        out = []
        for arg in args:
            if isinstance(arg, ast.Starred) and isinstance(arg.value, (ast.List, ast.Tuple)):
                out.extend(expanded_arguments(arg.value.elts))
            else:
                out.append(arg)
        return out

    def argument_candidates(args, index):
        # An opaque expansion can be empty or move later expressions to the
        # right. Retain every expression that could occupy the requested slot.
        out, minimum, uncertain = [], 0, False
        for arg in args:
            if isinstance(arg, ast.Starred):
                if minimum <= index:
                    out.append(arg)
                    uncertain = True
            else:
                if minimum == index or uncertain and minimum <= index:
                    out.append(arg)
                minimum += 1
        return out

    def possible_targets(node, seen=()):
        # Discovery retains every import/alias origin. A later import must not
        # erase a process API from another branch or scope in this file.
        if isinstance(node, (ast.IfExp, ast.BoolOp)):
            values = (node.body, node.orelse) if isinstance(node, ast.IfExp) else node.values
            return {target for value in values for target in possible_targets(value, seen)}
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ast.unparse(node)
            if name in seen:
                return set()
            targets = set(imports.get(name, ()))
            if name in parameter_defaults:
                # A default is a possible origin, never proof of the value an
                # arbitrary caller supplies for that parameter.
                targets.add('unknown parameter:' + name)
            for value in assignments.get(name, ()):
                targets.update(possible_targets(value, (*seen, name)))
            if isinstance(node, ast.Attribute):
                targets.update(parent + '.' + node.attr
                               for parent in possible_targets(node.value, (*seen, name)))
            elif not targets:
                targets.add(name)
            return targets
        if isinstance(node, ast.Call) and node.args:
            factories = possible_targets(node.func, seen)
            args = expanded_arguments(node.args)
            targets = set()
            if 'functools.partial' in factories and args:
                targets.update(possible_targets(args[0], seen))
                targets.update('unknown factory:' + factory for factory in factories
                               if factory != 'functools.partial')
            if factories & {'__import__', 'importlib.import_module'}:
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    targets.add(node.args[0].value)
            if 'multiprocessing.get_context' in factories:
                targets.add('multiprocessing')
            return targets
        return set()

    def proof_target(node, seen=()):
        # Imported constants/modules only prove flags while their bindings are
        # stable. Process discovery stays conservative even when proof is lost.
        if isinstance(node, (ast.Name, ast.Attribute)):
            # Opaque wildcard exports can replace any named binding.
            if '*' in imports:
                return ''
            name = ast.unparse(node)
            values = assignments.get(name, [])
            if values:
                if len(values) == 1 and name not in seen and name not in imports:
                    return proof_target(values[0], (*seen, name))
                return ''
            if isinstance(node, ast.Attribute):
                parent = proof_target(node.value, seen)
                return parent + '.' + node.attr if parent else ''
            origins = imports.get(name, {name})
            return next(iter(origins)) if len(origins) == 1 else ''
        if isinstance(node, ast.Call) and node.args:
            if proof_target(node.func, seen) in ('__import__', 'importlib.import_module'):
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    return node.args[0].value
        return ''

    def flag_number(name, seen=()):
        # A module alias can write the same flag attribute as subprocess itself.
        # Keep every possible write; an ambiguous owner cannot prove its value.
        target = 'subprocess.' + name
        values = [value if proof_target(attribute.value) == 'subprocess' else None
                  for attribute, value in attribute_assignments
                  if attribute.attr == name and 'subprocess' in possible_targets(attribute.value)]
        if values:
            return number(values[0], (*seen, target)) if len(values) == 1 and target not in seen else None
        return FLAGS.get(name)

    def number(node, seen=()):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if '*' in imports and isinstance(node, (ast.Name, ast.Attribute)):
            return None
        if isinstance(node, ast.Attribute) and proof_target(node.value) == 'subprocess' and node.attr in FLAGS:
            return flag_number(node.attr, seen)
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ast.unparse(node)
            values = assignments.get(name, [])
            if values:
                return number(values[0], (*seen, name)) if len(values) == 1 and name not in seen and name not in imports else None
            target = proof_target(node)
            if target.startswith('subprocess.'):
                return flag_number(target.split('.')[-1], seen)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left, right = number(node.left, seen), number(node.right, seen)
            if left is not None and right is not None:
                return left | right
        if isinstance(node, ast.IfExp):
            # Only a literal platform selector is understood. Other conditions
            # must be reviewed, rather than assuming the flag-bearing branch.
            condition = ast.unparse(node.test)
            selector = proof_target(node.test.left) if isinstance(node.test, ast.Compare) else ''
            if selector in ('os.name', 'sys.platform') and condition in ("os.name == 'nt'", "sys.platform == 'win32'"):
                return number(node.body, seen)
            if selector in ('os.name', 'sys.platform') and condition in ("os.name != 'nt'", "sys.platform != 'win32'"):
                return number(node.orelse, seen)
        if isinstance(node, ast.Call) and proof_target(node.func) in ('getattr', 'builtins.getattr'):
            # The spelling alone is not proof: local helpers, parameters and
            # wildcard imports can replace the builtin. Its module may change too.
            replaced = '*' in imports or any(attribute.attr == 'getattr' and
                'builtins' in possible_targets(attribute.value) for attribute, _ in attribute_assignments)
            if (not replaced and len(node.args) in (2, 3) and not node.keywords and
                    proof_target(node.args[0]) == 'subprocess' and isinstance(node.args[1], ast.Constant) and
                    isinstance(node.args[1].value, str) and node.args[1].value in FLAGS):
                return flag_number(node.args[1].value, seen)
        return None

    def partial_bindings(node, seen=()):
        if node not in seen and isinstance(node, ast.Call) and (
                'functools.partial' in possible_targets(node.func)):
            bound = expanded_arguments(node.args)
            if bound:
                return [(origin, args + bound[1:], keywords + node.keywords)
                        for inner in callable_bindings(bound[0])
                        for origin, args, keywords in partial_bindings(inner, (*seen, node))]
        return [(node, [], [])]

    def callable_bindings(node, seen=()):
        # Inspect each default's bound arguments independently. Concatenating
        # competing prefixes would invent native flag slots and hide selectors.
        if isinstance(node, (ast.IfExp, ast.BoolOp)):
            values = (node.body, node.orelse) if isinstance(node, ast.IfExp) else node.values
            return [binding for value in values for binding in callable_bindings(value, seen)]
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ast.unparse(node)
            if name not in seen:
                values = dict.fromkeys((*parameter_defaults.get(name, ()), *assignments.get(name, ())))
                bindings = [binding for value in values if value is not None
                            for binding in callable_bindings(value, (*seen, name))]
                if name in imports:
                    bindings.append(node)
                if bindings:
                    return bindings
        return [node]

    def mutable_callable(node, bindings):
        # Effective inputs are inspected per binding. Callable and alias
        # mutation are shared across those alternatives.
        bound = {operand for _, args, keywords in bindings for operand in (*args, *keywords)}
        return mutable_input(node, exclude=bound)

    out = []

    def command_literals(node, seen=()):
        value = command_prefix_text(node)
        if value is not None:
            return [value.decode('utf-8', errors='replace') if isinstance(value, bytes) else value]
        if isinstance(node, (ast.List, ast.Tuple)):
            return [literal for item in argument_candidates(expanded_arguments(node.elts), 0)
                    for literal in command_literals(item, seen)]
        if isinstance(node, ast.Starred):
            return command_literals(node.value, seen)
        if isinstance(node, ast.IfExp):
            return command_literals(node.body, seen) + command_literals(node.orelse, seen)
        if isinstance(node, ast.BoolOp):
            return [literal for value in node.values for literal in command_literals(value, seen)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return [literal for part in contributing_parts(node, seen)
                    for literal in command_literals(part, seen)]
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ast.unparse(node)
            if name not in seen:
                return [literal for value in assignments.get(name, [])
                        for literal in command_literals(value, (*seen, name))]
        return []

    def opaque_command(node, seen=()):
        if isinstance(node, ast.Starred):
            return True
        if isinstance(node, (ast.List, ast.Tuple)):
            return any(opaque_command(item, seen)
                       for item in argument_candidates(expanded_arguments(node.elts), 0))
        if isinstance(node, ast.IfExp):
            return opaque_command(node.body, seen) or opaque_command(node.orelse, seen)
        if isinstance(node, ast.BoolOp):
            return any(opaque_command(value, seen) for value in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return any(opaque_command(part, seen) for part in contributing_parts(node, seen))
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ast.unparse(node)
            return name not in seen and any(opaque_command(value, (*seen, name))
                                           for value in assignments.get(name, []))
        return False

    def may_be_null(node, seen=()):
        if isinstance(node, ast.JoinedStr) or literal_command_text(node) is not None:
            return False
        if isinstance(node, ast.IfExp):
            return may_be_null(node.body, seen) or may_be_null(node.orelse, seen)
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ast.unparse(node)
            if name not in seen and len(assignments.get(name, [])) == 1:
                return may_be_null(assignments[name][0], (*seen, name))
        return True

    def expanded_keywords(keywords):
        # Literal dictionaries use insertion/overwrite order, including nested
        # ** entries. Keep opaque expansions as markers: they can override a
        # partial's flags or executable even when earlier defaults were safe.
        out = []
        for keyword in keywords:
            if keyword.arg is not None or not isinstance(keyword.value, ast.Dict):
                out.append(keyword)
                continue
            for key, value in zip(keyword.value.keys, keyword.value.values):
                if key is None:
                    out.extend(expanded_keywords([ast.keyword(arg=None, value=value)]))
                elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                    out.append(ast.keyword(arg=key.value, value=value))
                else:
                    out.append(ast.keyword(arg=None, value=value))
        return out

    def inspect_call(node, target, ambiguous, bound_args, bound_keywords, callable_changed):
        module, _, leaf = target.rpartition('.')
        is_start = process_api(target)
        # Dynamic lookup or wildcard imports of process APIs cannot silently
        # conceal a start from this check.
        if target in ('getattr', 'builtins.getattr') and node.args:
            owners = possible_targets(node.args[0])
            selected = node.args[1] if len(node.args) > 1 else None
            literal = isinstance(selected, ast.Constant) and isinstance(selected.value, str)
            legacy = owners & {'subprocess', 'os'} and (not literal or selected.value not in FLAGS)
            modeled = literal and any(process_api(owner + '.' + selected.value) for owner in owners)
            opaque = not literal and owners & {'asyncio', 'asyncio.subprocess', 'multiprocessing', 'concurrent.futures'}
            if legacy or modeled or opaque:
                out.append(Site(node.lineno, 'dynamic process API', 'resolve the process API explicitly'))
        if not is_start:
            return
        # A partial prepends positional arguments and merges keyword defaults.
        # Use the resulting call for both command selection and FFI flag slots.
        args = expanded_arguments(bound_args + node.args)
        keywords = expanded_keywords(bound_keywords + node.keywords)
        flag = next((item.value for item in reversed(keywords) if item.arg == 'creationflags'), None)
        layout = native_layout(leaf)
        flag_index = layout[2] if layout else 5
        if leaf.startswith('CreateProcess') and len(args) > flag_index:
            flag = None if any(isinstance(arg, ast.Starred) for arg in args[:flag_index+1]) else args[flag_index]
        value = number(flag)
        why = None if value is not None and value & NO_WINDOW and not value & FORBIDDEN else (
            'DETACHED_PROCESS/CREATE_NEW_CONSOLE defeats windowless launch' if value is not None and value & FORBIDDEN
            else 'CREATE_NO_WINDOW is missing or delegated; supply exact review evidence')
        if module == 'os' or module == 'subprocess' and leaf in ('getoutput', 'getstatusoutput'):
            why = 'process API has no creationflags parameter; use subprocess with explicit flags'
        if ambiguous and why is None:
            why = 'ambiguous process API binding; supply exact review evidence'
        if '*' in imports and why is None:
            why = 'wildcard imports can replace process bindings; supply exact review evidence'
        if any(keyword.arg is None for keyword in keywords) and why is None:
            why = 'expanded process keywords are opaque; supply exact review evidence'
        command_keyword = 'args'
        if module in ('asyncio', 'asyncio.subprocess'):
            command_keyword = {'create_subprocess_exec': 'program',
                               'create_subprocess_shell': 'cmd'}.get(leaf, 'args')
        commands = argument_candidates(args, 0)
        if all(isinstance(arg, ast.Starred) for arg in args):
            commands.append(next((k.value for k in reversed(keywords) if k.arg == command_keyword), None))
        # executable= overrides the program selected by argv. functools.partial
        # defaults are merged before the call's own keywords, so the last value
        # is the actual override. Inspect it as well as literal command text.
        executable = next((k.value for k in reversed(keywords) if k.arg == 'executable'), None)
        executables = [executable]
        if module == 'subprocess' and leaf in {'Popen', 'run', 'call', 'check_call', 'check_output'}:
            executables.extend(argument_candidates(args, 2))
        if layout:
            executables = argument_candidates(args, layout[0]) or [None]
            commands = (argument_candidates(args, layout[1])
                        if any(may_be_null(executable) for executable in executables) else [])
        selected = executables + commands
        bare = any(native_interpreter(literal) for expression in selected
                   for literal in command_literals(expression))
        if (any(isinstance(arg, ast.Starred) for arg in args) or
                any(opaque_command(expression) for expression in selected)) and not bare and (
                value is None or not value & FORBIDDEN):
            why = 'expanded process positional arguments are opaque; supply exact review evidence'
        if bare:
            why = 'bare Python selector: use sys.executable or an explicitly configured interpreter path'
        elif why is None and any('functools.Placeholder' in possible_targets(arg) for arg in bound_args):
            why = 'partial positional placeholder requires exact review evidence'
        elif why is None and mutated_objects and (
                callable_changed or mutable_input(flag) or
                any(mutable_input(expression) for expression in executables) or
                any(mutable_input(expression, command=True) for expression in commands)):
            why = 'mutable process input is changed; supply exact review evidence'
        out.append(Site(node.lineno, target, why, bare))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            targets = possible_targets(node.func)
            bindings = [bound for binding in callable_bindings(node.func) for bound in partial_bindings(binding)]
            callable_changed = bool(mutated_objects) and any(map(process_api, targets)) and (
                mutable_callable(node.func, bindings))
            by_target = {}
            for origin, args, keywords in bindings:
                for target in possible_targets(origin) & targets:
                    by_target.setdefault(target, []).append((args, keywords))
            for target in sorted(targets):
                matching = by_target.get(target)
                # Argument resolution cannot remove a discovered process start.
                for args, keywords in matching or (([], []),):
                    inspect_call(node, target, len(targets) > 1 or matching is None,
                                 args, keywords, callable_changed)
        if isinstance(node, ast.ImportFrom) and node.module in ('subprocess', 'os', 'asyncio', 'asyncio.subprocess'):
            if any(alias.name == '*' for alias in node.names):
                out.append(Site(node.lineno, 'wildcard process API', 'import the process API explicitly'))
    return sorted(set(out), key=lambda site: (site.line, site.kind))


# Character classification stays with the receiving CPython Unicode database;
# the source-built native lexer owns scanning, comments and literal boundaries.
RUST_CLASSES = tuple(re.compile(pattern) for pattern in (r'\s', r'\w', r'\d'))
RUST_REQUEST = b'WSLXRQ1\n'
RUST_RESPONSE = b'WSLXRS1\n'


RUST_ESCAPE = re.compile(r'''\\(?:u\{([0-9a-fA-F_]+)\}|x([0-9a-fA-F]{2})|\n[ \t\r\n]*|[nrt0\\'"])''')


def rust_tokens(text):
    """Receive character spans from this checkout's portable native lexer.

    No installed/PATH provider, on-demand build or Python-lexer fallback is
    selected. Failure is a refusal, never an empty successful inspection.
    """
    executable = Path(__file__).resolve().parents[1] / 'target/source-lexer/bin' / (
        'winwatch-source-lexer.exe' if sys.platform == 'win32' else 'winwatch-source-lexer')
    request = bytearray(RUST_REQUEST + struct.pack('<Q', len(text)))
    for character in text:
        classes = sum(1 << index for index, pattern in enumerate(RUST_CLASSES)
                      if pattern.fullmatch(character))
        request.extend(struct.pack('<IB', ord(character), classes))
    try:
        result = subprocess.run([str(executable)], input=request,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=60, check=True,
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except subprocess.CalledProcessError as error:
        message = (error.stderr or b'').decode('utf-8', errors='replace').strip()
        if error.returncode == 1 and message in (
                'unclosed Rust block comment', 'unclosed Rust raw string'):
            raise ValueError(message) from error
        raise ValueError(f'native Rust tokenizer failed ({error.returncode}): {message}') from error
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f'cannot run source-built Rust tokenizer {executable}: {error}') from error
    return rust_token_spans(text, result.stdout)


def rust_token_spans(text, response):
    """Validate one complete native response and slice exact original spelling."""
    if len(response) < 24 or response[:8] != RUST_RESPONSE:
        raise ValueError('invalid native Rust tokenizer response header')
    source_len, count = struct.unpack_from('<QQ', response, 8)
    if source_len != len(text) or count > source_len or len(response) != 24 + count * 17:
        raise ValueError('invalid native Rust tokenizer response length')
    out, previous = [], 0
    for index in range(count):
        start, end, string = struct.unpack_from('<QQB', response, 24 + index * 17)
        if not previous <= start < end <= source_len or string not in (0, 1):
            raise ValueError('invalid native Rust tokenizer span')
        literal = text[start:end]
        out.append(('<string>' if string else literal, start, literal))
        previous = end
    return out


def rust_sites(text):
    tokens = rust_tokens(text)
    words = [t[0] for t in tokens]
    aliases = {'Command'}
    ffi_aliases = {}
    for i in range(len(words) - 2):
        if words[i:i+2] == ['Command', 'as']:
            aliases.add(words[i+2])
        if words[i].startswith(('CreateProcess', 'ShellExecute', 'WinExec', 'posix_spawn')) and words[i+1] == 'as':
            ffi_aliases[words[i+2]] = words[i]

    def arguments(opening):
        if words[opening:opening+1] != ['(']:
            return []
        parts, current, depth = [], [], 0
        for token in tokens[opening+1:]:
            word = token[0]
            if depth == 0 and word in (',', ')'):
                parts.append(current)
                if word == ')':
                    return parts
                current = []
                continue
            if word in ('(', '[', '{'):
                depth += 1
            elif word in (')', ']', '}'):
                depth -= 1
            current.append(token)
        return []

    def literal_value(literal):
        literal = literal.replace('\r\n', '\n')
        if literal.startswith(('r', 'br', 'cr')):
            quote = literal.index('"')
            hashes = literal[:quote].count('#')
            return literal[quote+1:len(literal)-1-hashes]
        byte_literal = literal.startswith('b"')
        body = literal[2:-1] if byte_literal else literal[1:-1]

        def escaped(match):
            if match[1] is not None:
                digits = match[1].replace('_', '')
                if not 1 <= len(digits) <= 6:
                    raise ValueError('invalid Rust Unicode escape')
                scalar = int(digits, 16)
                if 0xd800 <= scalar <= 0xdfff:
                    raise ValueError('invalid Rust Unicode scalar')
                return chr(scalar)
            if match[2] is not None:
                return chr(int(match[2], 16))
            value = match[0][1:]
            if value.startswith('\n'):
                return ''
            return {'n': '\n', 'r': '\r', 't': '\t', '0': '\0',
                    '\\': '\\', "'": "'", '"': '"'}[value]

        try:
            # Substitution visits source escapes once: a decoded backslash must
            # not start a second escape. Rust continuation whitespace disappears.
            value = RUST_ESCAPE.sub(escaped, body)
            return bytes(map(ord, value)).decode('utf-8', errors='replace') if byte_literal else value
        except (OverflowError, ValueError):
            # Invalid literal forms remain opaque; this is not a Rust compiler.
            return literal.strip('"')

    def explicit_application(expression):
        # Only literal pointers and simple wide/ANSI literal macros prove the
        # application is non-NULL. Conditional/dynamic expressions may fall back.
        words = [token[0] for token in expression]
        if words == ['<string>']:
            return True
        if len(words) >= 5 and words[-5:] in (
                ['w', '!', '(', '<string>', ')'], ['s', '!', '(', '<string>', ')']):
            prefix = words[:-5]
            return len(prefix) % 2 == 0 and all(
                token == '::' if i % 2 else token.isidentifier()
                for i, token in enumerate(prefix))
        return False
    out = []
    for i, (word, offset, _) in enumerate(tokens):
        constructor = word in aliases and words[i+1:i+3] == ['::', 'new']
        launch = (word in ('spawn', 'spawn_with', 'status', 'output', 'exec') and i > 0 and words[i-1] == '.' and words[i+1:i+2] == ['('])
        ffi = (word in ffi_aliases or word.startswith(('CreateProcess', 'ShellExecute', 'WinExec', 'posix_spawn'))) and words[i+1:i+2] == ['(']
        if not (constructor or launch or ffi):
            continue
        bare = False
        args = arguments(i+3 if constructor else i+1)
        selected = args[:1] if constructor else []
        layout = native_layout(ffi_aliases.get(word, word)) if ffi else None
        if layout and len(args) > layout[0]:
            selected = [args[layout[0]]]
            if not explicit_application(args[layout[0]]) and len(args) > layout[1]:
                selected.append(args[layout[1]])
        for expression in selected:
            for token, _, literal in expression:
                if token == '<string>':
                    value = literal_value(literal)
                    is_interpreter = native_interpreter(value) if layout else INTERPRETER.match(value)
                    if is_interpreter:
                        bare = True
        problem = ('bare Python selector: use an explicitly configured interpreter path' if bare else
                   'Rust process candidate: review creation flags at the constructor and actual executor')
        out.append(Site(text.count('\n', 0, offset)+1,
                        'Rust ' + ('Command::new' if constructor else word), problem, bare))
    return out


def source_language(path):
    # .pyw runs under the GUI interpreter on Windows and has Python syntax.
    # Windows accepts extension case variants; receiving checks run on Linux too.
    path = str(path).lower()
    if path.endswith(('.py', '.pyw')):
        return 'python'
    return 'rust' if path.endswith('.rs') else None


def inspect(path, text):
    language = source_language(path)
    if language is None:
        raise ValueError('unsupported process-start source language: ' + str(path))
    return python_sites(text) if language == 'python' else rust_sites(text)


def review_evidence_matches(root, review):
    if not review.get('evidence'):
        return False
    for evidence in review['evidence']:
        relative = Path(evidence['path'])
        if relative.is_absolute() or '..' in relative.parts:
            return False
        source = root / relative
        if not source.is_file() or digest(source.read_text(encoding='utf-8-sig')) != evidence['sha256']:
            return False
    return True


def review_covers(root, path, text, site, reviews):
    if site.interpreter or site.problem and 'defeats windowless launch' in site.problem:
        return False
    for review in reviews:
        if (review.get('path'), review.get('line'), review.get('kind'), review.get('sha256')) != (
                path, site.line, site.kind, digest(text)):
            continue
        if not review.get('reason', '').strip():
            continue
        if review_evidence_matches(root, review):
            return True
    return False


def changed_source_links(root, base, changed):
    """Include tracked source links whose current targets overlap changed paths."""
    links = []
    for entry in git(root, 'ls-files', '--stage', '-z').decode().split('\0'):
        if entry.startswith('120000 '):
            _, separator, path = entry.partition('\t')
            if not separator:
                raise ValueError('source link index entry lacks a path')
            if source_language(path) is not None:
                links.append(path)
    if not links:
        return []
    # Keep deletions and both rename endpoints for linked sources, while the
    # direct source inventory retains its existing deletion policy.
    changed = set(changed)
    changed.update(git(root, 'diff', '--name-only', '-z', '--no-renames', base, '--').decode().split('\0'))
    changed.discard('')
    targets = {(root / path).resolve(strict=False) for path in changed}
    selected = []
    for path in links:
        # Direct source changes already follow the main inventory's policy,
        # which deliberately excludes deletion of the source itself.
        if path in changed:
            continue
        target = (root / path).resolve(strict=False)
        # A changed directory link can redirect a source below its new target.
        if any(parent in targets for parent in (target, *target.parents)):
            selected.append(path)
    return selected


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', default='origin/main')
    parser.add_argument('--all', action='store_true')
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    root = args.root.resolve()
    reviews = load_reviews(root)
    tracked = git(root, 'ls-files', '-z').decode().split('\0')
    if args.all:
        paths = tracked
    else:
        base = args.base
        if git(root, 'cat-file', '-t', base).strip() == b'commit':
            # Main may advance during qualification. Inventory changes this
            # branch introduces, not reversions of newer, unrelated main work.
            base = git(root, 'merge-base', base, 'HEAD').decode().strip()
        # Include staged and unstaged changes as well as branch commits. Inspect
        # the whole changed file: changing an alias or flag can affect old calls.
        paths = git(root, 'diff', '--name-only', '-z', '--diff-filter=ACMRT', base, '--').decode().split('\0')
        paths += git(root, 'ls-files', '--others', '--exclude-standard', '-z').decode().split('\0')
        # A deletion-only range can invalidate an unchanged source link even
        # when neither the filtered diff nor untracked inventory selects a path.
        try:
            paths += changed_source_links(root, base, paths)
        except (OSError, RuntimeError, ValueError) as error:
            print(f'process-starts: cannot inspect linked source inventory: {error}')
            return True
        # Evidence edits can invalidate an unchanged delegated executor. Revisit
        # surviving tracked sources, retaining normal source-deletion exclusion.
        affected = [review['path'] for review in reviews
                    if review.get('path') in tracked and
                    ((root / review['path']).exists() or (root / review['path']).is_symlink()) and
                    not review_evidence_matches(root, review)]
        try:
            affected += changed_review_sources(root, base)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f'process-starts: cannot inspect previous review inventory: {error}')
            return True
        paths += [path for path in affected if path in tracked and
                  ((root / path).exists() or (root / path).is_symlink())]
    failures, count = [], 0
    for path in sorted(set(paths)):
        if source_language(path) is None:
            continue
        source = root / path
        try:
            if not source.is_file():
                raise ValueError('selected source is unavailable or not a regular file')
            text = source.read_text(encoding='utf-8-sig')
            sites = inspect(path, text)
        except (OSError, SyntaxError, ValueError) as error:
            failures.append(f'{path}: cannot inspect source: {error}')
            continue
        for site in sites:
            count += 1
            if site.problem and not review_covers(root, path, text, site, reviews):
                failures.append(f'{path}:{site.line}: {site.kind}: {site.problem}')
    for failure in failures:
        print(failure)
    print(f'process-starts: {count} candidates inspected; {len(failures)} unreviewed')
    return bool(failures)


if __name__ == '__main__':
    sys.exit(main())

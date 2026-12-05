#!/usr/bin/env python3
"""Source-private Rustfmt handoff: emit copy-ranges, never private source bytes.

The recipient reconstructs from its exact privately fetched original file.
Only source indices/lengths, SHA-256 commitments, and restricted whitespace/
punctuation literals may leave the isolated formatter process. No paths from
private source are interpolated into public logs.
"""
import argparse
import hashlib
import json
import pathlib
import subprocess

SAFE_LITERAL = frozenset(' \t\r\n,;:()[]{}')
MAX_COPY = 8192
MAX_OPS = 20000


def make_recipe(original: str, formatted: str) -> dict:
    if not original or not formatted:
        raise ValueError('empty input')
    ops: list[list] = []
    pos = 0
    while pos < len(formatted):
        max_len = min(MAX_COPY, len(formatted) - pos)
        low, high = 1, max_len
        best_start, best_length = -1, 0
        while low <= high:
            size = (low + high) // 2
            start = original.find(formatted[pos:pos + size])
            if start >= 0:
                best_start, best_length = start, size
                low = size + 1
            else:
                high = size - 1
        if best_length:
            if ops and isinstance(ops[-1][0], int) and ops[-1][0] + ops[-1][1] == best_start:
                ops[-1][1] += best_length
            else:
                ops.append([best_start, best_length])
            pos += best_length
        else:
            literal = formatted[pos]
            if literal not in SAFE_LITERAL:
                raise ValueError('private source token cannot be reproduced using copy ranges')
            if ops and isinstance(ops[-1][0], str):
                ops[-1][0] += literal
            else:
                ops.append([literal])
            pos += 1
        if len(ops) > MAX_OPS:
            raise ValueError('recipe exceeds limits')
    if any(isinstance(item[0], str) and any(ch not in SAFE_LITERAL for ch in item[0]) for item in ops):
        raise ValueError('unsafe literal')
    rebuilt = ''.join(original[item[0]:item[0] + item[1]] if isinstance(item[0], int)
                      else item[0] for item in ops)
    if rebuilt != formatted:
        raise ValueError('recipe reconstruction mismatch')
    return {
        'source_sha256': hashlib.sha256(original.encode()).hexdigest(),
        'formatted_sha256': hashlib.sha256(formatted.encode()).hexdigest(),
        'source_codepoints': len(original),
        'formatted_codepoints': len(formatted),
        'ops': ops,
    }


def self_test() -> None:
    examples = [
        ('fn main(){let x=1;\n}\n', 'fn main() {\n    let x = 1;\n}\n'),
        ('let s="नमस्ते";\n', 'let s = "नमस्ते";\n'),
        ('use a::{Beta,Alpha};\n', 'use a::{Alpha, Beta};\n'),
    ]
    for old, new in examples:
        result = make_recipe(old, new)
        assert len(result['source_sha256']) == 64
        assert ''.join(old[x[0]:x[0] + x[1]] if isinstance(x[0], int) else x[0] for x in result['ops']) == new
        assert all(isinstance(x[0], int) or set(x[0]) <= SAFE_LITERAL for x in result['ops'])
    try:
        make_recipe('abc', 'private new content')
    except ValueError:
        pass
    else:
        raise AssertionError('unsafe code literal accepted')
    print('FORMAT_RECIPE_SELF_TEST=PASS')


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument('--self-test', action='store_true')
    p.add_argument('--source-root')
    p.add_argument('--file')
    p.add_argument('--expected-revision')
    args = p.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.source_root or not args.file or not args.expected_revision:
        return 2
    rel = pathlib.PurePosixPath(args.file)
    allowed_q06_cli = frozenset({
        'tools/q06-fixed-corpus-analyzer/src/main.rs',
        'tools/q06-fixed-corpus-analyzer/tests/cli.rs',
    })
    if ((not args.file.startswith('crates/noerith-') and
         args.file not in allowed_q06_cli) or
        rel.suffix != '.rs' or '..' in rel.parts or rel.is_absolute()):
        return 2
    root = pathlib.Path(args.source_root).resolve(strict=True)
    target = root / rel
    if not target.resolve(strict=True).is_relative_to(root):
        return 2
    try:
        current_revision = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], stderr=subprocess.DEVNULL).decode().strip()
        if current_revision != args.expected_revision:
            return 2
        old = subprocess.check_output(['git', '-C', str(root), 'show', f'{args.expected_revision}:{rel}'], stderr=subprocess.DEVNULL).decode('utf-8')
        new = target.read_text('utf-8')
        recipe = make_recipe(old, new)
    except (ValueError, UnicodeError, OSError, subprocess.CalledProcessError):
        print('FORMAT_RECIPE_UNAVAILABLE=FAIL_CLOSED')
        return 0
    print('FORMAT_RECIPE_JSON=' + json.dumps(recipe, ensure_ascii=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

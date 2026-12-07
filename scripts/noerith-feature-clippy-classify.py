#!/usr/bin/env python3
"""Source-free allowlisted classification of private Rust Clippy diagnostics.

Never emit compiler messages, snippets, original paths, source symbols, or
payloads outside the authorized ephemeral runner.
"""
import json
import pathlib
import re
import sys

_ALLOWED = frozenset({
    "owner_terminal.rs", "owner_session.rs", "owner_local_oci.rs",
    "owner_work_copy_inventory.rs",
    "owner_note_catalog.rs", "owner_note_view.rs", "owner_note_search.rs",
    "owner_note_delete.rs", "lib.rs", "loaded_single_file.rs",
    "source_output_fence.rs", "unix_text_output.rs",
})
_CODE = re.compile(r"(?:E[0-9]{4}|clippy::[a-z_0-9]+)\Z")


def classify(lines):
    codes = set()
    locations = set()
    errors = 0
    for raw in lines:
        try:
            event = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if not isinstance(event, dict) or event.get("reason") != "compiler-message":
            continue
        msg = event.get("message")
        if not isinstance(msg, dict) or msg.get("level") != "error":
            continue
        errors += 1
        code = msg.get("code")
        value = code.get("code") if isinstance(code, dict) else None
        if isinstance(value, str) and _CODE.fullmatch(value):
            codes.add(value)
        spans = msg.get("spans", [])
        if not isinstance(spans, list):
            continue
        for span in spans[:10]:
            if not isinstance(span, dict) or span.get("is_primary") is not True:
                continue
            location = span.get("file_name")
            line = span.get("line_start")
            if not isinstance(location, str) or not isinstance(line, int) or isinstance(line, bool):
                continue
            basename = location.rsplit("/", 1)[-1]
            if basename in _ALLOWED and 1 <= line <= 100_000:
                locations.add((basename, line))
    print("S04_FEATURE_FAST_JSON_ERROR_COUNT=" + str(errors))
    for code in sorted(codes)[:8]:
        print("S04_FEATURE_FAST_EXACT_LINT=" + code)
    for name, line in sorted(locations)[:8]:
        print("S04_FEATURE_FAST_EXACT_LOCATION=" + name + ":" + str(line))


def self_test():
    import contextlib
    import io

    fake = json.dumps({
        "reason": "compiler-message",
        "message": {
            "level": "error",
            "code": {"code": "clippy::question_mark"},
            "message": "SENSITIVE_SENTINEL_should_never_leave_private_runner",
            "rendered": "SENSITIVE_SENTINEL_should_never_leave_private_runner",
            "spans": [
                {"is_primary": True, "file_name": "/private/owner_terminal.rs", "line_start": 413},
                {"is_primary": True, "file_name": "/private/secret_user_name.rs", "line_start": 123},
            ],
        },
    })
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        classify([fake, "{not json}", json.dumps({"reason": "compiler-artifact"})])
    observed = output.getvalue()
    expected = (
        "S04_FEATURE_FAST_JSON_ERROR_COUNT=1\n"
        "S04_FEATURE_FAST_EXACT_LINT=clippy::question_mark\n"
        "S04_FEATURE_FAST_EXACT_LOCATION=owner_terminal.rs:413\n"
    )
    if observed != expected or "SENSITIVE_SENTINEL" in observed or "/private/" in observed:
        raise SystemExit("S04_CLIPPY_CLASSIFIER_SELF_TEST=FAIL")
    print("S04_CLIPPY_CLASSIFIER_SELF_TEST=PASS")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        self_test()
    elif len(sys.argv) == 2:
        path = pathlib.Path(sys.argv[1])
        if not path.is_file() or path.stat().st_size > 8_000_000:
            raise SystemExit("S04_FEATURE_FAST_LOG_UNAVAILABLE")
        with path.open(encoding="utf-8", errors="replace") as stream:
            classify(stream)
    else:
        raise SystemExit("usage: noerith-feature-clippy-classify.py --self-test | PRIVATE_LOG")

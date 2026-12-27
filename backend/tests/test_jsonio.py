"""app.core.jsonio keeps the strictness that callers relied on in orjson."""

import enum
import json
import tracemalloc
import uuid
from datetime import UTC, datetime

import pytest

from app.core import jsonio


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"[NaN]",
        b"[Infinity]",
        b"[-Infinity]",
        b"[1e999]",
        b"\xef\xbb\xbf{}",
        "{}".encode("utf-16"),
        b'"\xff"',
        b'"\\ud800"',
        b'{"a": ["\\uDC00"]}',
        b"[" * 200_000,
        b"1" * 5000,
    ],
)
def test_loads_refuses(raw):
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(raw)


def test_loads_accepts_surrogate_pairs_and_text():
    assert jsonio.loads(b'"\\ud83d\\ude00"') == "\U0001f600"
    assert jsonio.loads('{"a": 1.5}') == {"a": 1.5}


def test_dumps_is_compact_utf8():
    assert jsonio.dumps({"a": [1, "h\u00e9"]}) == '{"a":[1,"h\u00e9"]}'.encode()


def test_dumps_writes_non_finite_numbers_as_null():
    assert jsonio.dumps({"a": [float("nan"), (float("inf"), 1.5)]}) == b'{"a":[null,[null,1.5]]}'


def test_dumps_types():
    class Kind(enum.StrEnum):
        npm = "npm"

    when = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert json.loads(jsonio.dumps([when, uuid.UUID(int=1), Kind.npm])) == [
        "2026-01-02T03:04:05+00:00",
        "00000000-0000-0000-0000-000000000001",
        "npm",
    ]
    with pytest.raises(TypeError):
        jsonio.dumps({1, 2})


@pytest.mark.parametrize("depth", range(1, 200, 7))
@pytest.mark.parametrize("padding", [0, 1, 7, 63, 1000])
def test_nested_arrays_round_trip(depth, padding):
    value = "x" * padding
    for _ in range(depth):
        value = [value]
    assert jsonio.loads(jsonio.dumps(value)) == value


def test_loads_surrogate_check_does_not_copy_the_document():
    # One literal and one escaped emoji must not make loads re-encode an
    # 8 MB document: that copy alone pushed a publish past the memory limit.
    head = b'{"data": "'
    tail = b'", "lit": "\xf0\x9f\x98\x80", "esc": "\\ud83d\\ude00"}'
    raw = head + b"a" * (8 * 1024 * 1024 - len(head) - len(tail)) + tail
    tracemalloc.start()
    try:
        value = jsonio.loads(raw)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert value["lit"] == value["esc"] == "\U0001f600"
    assert peak < 7 * len(raw)


@pytest.mark.parametrize(
    "make",
    [
        lambda depth: b"[" * depth + b"1" + b"]" * depth,
        lambda depth: b'{"a":' * depth + b"1" + b"}" * depth,
    ],
)
def test_loads_depth_limit(make):
    assert jsonio.loads(make(1024)) is not None
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(make(1025))

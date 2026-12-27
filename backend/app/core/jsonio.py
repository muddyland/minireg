"""JSON encoding and decoding for the whole backend, on the standard library.

orjson did this until CVE-2026-120506 and three related flaws, which have no
fixed release. Everything goes through this module, so moving back is a change
to this file only.

The standard library is more lenient than orjson was. These functions keep the
strict behaviour callers and clients rely on:

* input must be UTF-8 (``json.loads`` guesses UTF-16 and UTF-32), and NaN,
  Infinity, numbers too large for a float and lone surrogates are refused. A
  lone surrogate would only fail later, when it is stored or sent;
* every way a document can be unreadable raises :class:`JSONDecodeError`,
  including nesting too deep for the parser;
* output is compact UTF-8 bytes, and NaN and Infinity are written as null.
"""

import json
import re
from datetime import date, datetime
from enum import Enum
from json import JSONDecodeError
from typing import Any
from uuid import UUID

__all__ = ["JSONDecodeError", "dumps", "loads"]


_SURROGATE_ESCAPE = re.compile(r"\\u[dD][89a-fA-F]")


def _parse_float(text: str) -> float:
    value = float(text)
    if value - value != 0:
        raise ValueError(f"{text} is out of range")
    return value


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def loads(data: bytes | bytearray | str) -> Any:
    try:
        text = data if isinstance(data, str) else data.decode("utf-8")
        value = json.loads(text, parse_constant=_refuse_constant, parse_float=_parse_float)
        if _SURROGATE_ESCAPE.search(text):
            # Pairs have become one character by now; encoding fails on a lone half.
            json.dumps(value, ensure_ascii=False).encode("utf-8")
        return value
    except JSONDecodeError:
        raise
    except (ValueError, RecursionError) as exc:
        raise JSONDecodeError(str(exc) or "invalid JSON", "", 0) from exc


def _default(value: Any) -> Any:
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"{type(value).__name__} is not JSON serializable")


def _finite(value: Any) -> Any:
    if isinstance(value, float):
        return value if value - value == 0 else None
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_finite(v) for v in value]
    return value


def dumps(value: Any) -> bytes:
    def encode(v: Any) -> str:
        return json.dumps(
            v, ensure_ascii=False, allow_nan=False, separators=(",", ":"), default=_default
        )

    try:
        text = encode(value)
    except ValueError:
        # Rare: a NaN or Infinity somewhere. Only then pay for a second walk.
        text = encode(_finite(value))
    return text.encode("utf-8")

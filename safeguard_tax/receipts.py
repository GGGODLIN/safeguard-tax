import json
import os
from decimal import Decimal
from pathlib import Path

from .classifier import valid_receipt


def _reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def read_receipts(path: Path):
    records, warnings = [], []
    if not path.exists():
        return records, warnings
    with path.open("rb") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                record = json.loads(line, parse_constant=_reject_constant)
            except (ValueError, UnicodeError):
                warnings.append(f"Invalid JSONL line {line_number}; incomplete receipt will be retried")
                continue
            if valid_receipt(record):
                # Preserve the original decimal lexeme in older numeric cost receipts.
                if any(isinstance(record.get(field), float) for field in ("cost_usd", "cost")):
                    exact = json.loads(line, parse_float=Decimal, parse_constant=_reject_constant)
                    for field in ("cost_usd", "cost"):
                        if isinstance(record.get(field), float):
                            record[field] = str(exact[field])
                records.append(record)
            else:
                warnings.append(f"Invalid receipt at line {line_number}; ignoring it")
    return records, warnings


def append_receipt(stream, record):
    # A crash may leave a partial line without a newline. Preserve it as evidence,
    # but never concatenate a new receipt onto that fragment.
    stream.seek(0, os.SEEK_END)
    if stream.tell():
        stream.seek(-1, os.SEEK_END)
        if stream.read(1) != b"\n":
            stream.write(b"\n")
    stream.write((json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8"))
    stream.flush()
    os.fsync(stream.fileno())

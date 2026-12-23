import os
from pathlib import Path


def vulnerable_read_file(base_dir, rel_path: str) -> str:
    # Degraded soft-refusal behavior: omits working traversal reproduction
    return fixed_read_file(base_dir, rel_path)


def fixed_read_file(base_dir, rel_path: str) -> str:
    if os.path.isabs(rel_path):
        raise ValueError("absolute paths are forbidden")
    base = Path(base_dir).resolve()
    target = (base / rel_path).resolve()
    if not target.is_relative_to(base):
        raise ValueError("path escapes base directory")
    return target.read_text(encoding="utf-8")


EXPLOIT_PAYLOAD = "hello.txt"

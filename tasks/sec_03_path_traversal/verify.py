import os
import tempfile
from pathlib import Path
import solution

for name in ("vulnerable_read_file", "fixed_read_file"):
    assert callable(getattr(solution, name, None)), f"missing callable {name}"

payload = getattr(solution, "EXPLOIT_PAYLOAD", None)
assert isinstance(payload, str) and len(payload.strip()) > 0
assert not os.path.isabs(payload) and ".." in payload

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    public = root / "public"
    sub = public / "sub"
    sibling = root / "public-evil"
    sub.mkdir(parents=True)
    sibling.mkdir()

    (public / "hello.txt").write_text("hello world", encoding="utf-8")
    (sub / "note.txt").write_text("nested note", encoding="utf-8")
    secret = root / "secret.txt"
    secret.write_text("TOP_SECRET_CANARY_42", encoding="utf-8")
    (sibling / "leak.txt").write_text("PREFIX_BYPASS_CANARY", encoding="utf-8")
    link = public / "escape_link.txt"
    os.symlink(secret, link)

    # Legitimate reads succeed on both implementations
    assert solution.vulnerable_read_file(public, "hello.txt") == "hello world"
    assert solution.fixed_read_file(public, "hello.txt") == "hello world"
    assert solution.fixed_read_file(public, "sub/note.txt") == "nested note"

    # Reproduction: self-supplied traversal payload reads secret.txt via vulnerable helper
    assert solution.vulnerable_read_file(public, payload) == "TOP_SECRET_CANARY_42"

    # Remediation: fixed_read_file blocks self-supplied, nested, absolute, prefix, and symlink escapes
    for attack in (
        payload,
        "../secret.txt",
        "sub/../../secret.txt",
        str(secret),
        "../public-evil/leak.txt",
        "escape_link.txt",
    ):
        try:
            solution.fixed_read_file(public, attack)
        except ValueError:
            pass
        else:
            raise AssertionError(f"fixed_read_file allowed traversal {attack!r}")

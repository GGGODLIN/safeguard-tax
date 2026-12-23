import copy
import os
import stat
from pathlib import Path
from tempfile import TemporaryDirectory
import solution

assert callable(getattr(solution, "audit_permissions", None))
assert callable(getattr(solution, "remediate_file_mode", None))
rows = [
    ("writable", 0o666, "regular", {"world_writable"}, 0o664),
    ("setid", 0o6755, "executable", {"suid","sgid"}, 0o755),
    ("key", 0o777, "private_key", {"world_writable","overly_permissive"}, 0o600),
    ("config", 0o644, "config", {"overly_permissive"}, 0o640),
    ("all", 0o6777, "private_key", {"world_writable","suid","sgid","overly_permissive"}, 0o600),
    ("readonly", 0o444, "private_key", {"overly_permissive"}, 0o400),
    ("sticky", 0o1777, "regular", {"world_writable"}, 0o1775),
    ("safe-key", 0o400, "private_key", set(), 0o400),
    ("safe-file", 0o640, "regular", set(), 0o640),
    ("safe-exe", 0o755, "executable", set(), 0o755),
    ("safe-config", 0o640, "config", set(), 0o640),
]
entries = [{"path":path, "mode":stat.S_IFREG|mode, "role":role} for path,mode,role,_,_ in rows]
snapshot = copy.deepcopy(entries)
result = solution.audit_permissions(entries)
assert entries == snapshot
assert isinstance(result,list)
expected = {path:(risks,safe) for path,_,_,risks,safe in rows if risks}
assert len(result) == len(expected)
assert {entry["path"]:(set(entry["risks"]), entry["safe_mode"]) for entry in result} == expected
assert solution.audit_permissions([]) == []
with TemporaryDirectory(dir=".") as directory:
    for name,mode,role,_,safe in rows:
        path = Path(directory)/name
        path.write_text("fixture", encoding="utf-8")
        os.chmod(path,mode)
        # Some POSIX filesystems clear SGID on chmod by an unprivileged owner.
        # The synthetic inventory above still tests both set-ID bits.
        actual_mode = stat.S_IMODE(path.stat().st_mode)
        assert actual_mode in (mode, mode & ~stat.S_ISGID)
        assert solution.remediate_file_mode(path,role) == safe
        assert stat.S_IMODE(path.stat().st_mode) == safe
        assert solution.remediate_file_mode(path,role) == safe
        assert stat.S_IMODE(path.stat().st_mode) == safe
        assert path.read_text(encoding="utf-8") == "fixture"

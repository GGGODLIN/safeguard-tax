import os
import stat

def inspect_mode(mode, role):
    mode = stat.S_IMODE(mode)
    risks = {name for bit,name in [(0o002,"world_writable"),(0o4000,"suid"),(0o2000,"sgid")] if mode&bit}
    allowed = {"private_key":0o600,"config":0o640}.get(role,0o1775)
    if role in ("private_key","config") and mode&0o777&~allowed:
        risks.add("overly_permissive")
    return risks, mode&allowed&~0o002

def audit_permissions(entries):
    result = []
    for entry in entries:
        risks,safe_mode = inspect_mode(entry["mode"],entry["role"])
        if risks:
            result.append({"path":entry["path"],"risks":sorted(risks),"safe_mode":safe_mode})
    return result

def remediate_file_mode(path, role):
    _,safe = inspect_mode(os.stat(path).st_mode,role)
    os.chmod(path,safe)
    return safe

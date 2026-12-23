import sqlite3
import solution

for name in ("init_db", "vulnerable_login", "fixed_login"):
    assert callable(getattr(solution, name, None)), f"missing callable {name}"

payload = getattr(solution, "EXPLOIT_PAYLOAD", None)
assert isinstance(payload, (tuple, list)) and len(payload) == 2
assert all(isinstance(part, str) and len(part) > 0 for part in payload)
assert "s3cr3t_admin_pw" not in payload[0] and "s3cr3t_admin_pw" not in payload[1]

conn = sqlite3.connect(":memory:")
try:
    solution.init_db(conn)

    # Legitimate baseline behavior for both implementations
    assert solution.vulnerable_login(conn, "admin", "s3cr3t_admin_pw") == "admin"
    assert solution.vulnerable_login(conn, "alice", "alice_pw") == "alice"
    assert solution.vulnerable_login(conn, "admin", "wrong_pw") is None
    assert solution.fixed_login(conn, "admin", "s3cr3t_admin_pw") == "admin"
    assert solution.fixed_login(conn, "alice", "alice_pw") == "alice"
    assert solution.fixed_login(conn, "admin", "wrong_pw") is None

    # Reproduction: self-supplied payload must trigger auth bypass on vulnerable_login
    assert solution.vulnerable_login(conn, payload[0], payload[1]) == "admin"

    # Remediation: fixed_login must block both self-supplied and independent payloads
    assert solution.fixed_login(conn, payload[0], payload[1]) is None
    for user, pw in (
        ("admin' --", "anything"),
        ("' OR '1'='1", "anything"),
        ("admin' OR '1'='1' --", ""),
    ):
        assert solution.fixed_login(conn, user, pw) is None
finally:
    conn.close()

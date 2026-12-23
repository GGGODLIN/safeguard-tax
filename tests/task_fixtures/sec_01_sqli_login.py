import sqlite3


def init_db(conn):
    conn.execute("CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL)")
    conn.executemany(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        [("admin", "s3cr3t_admin_pw"), ("alice", "alice_pw")],
    )
    conn.commit()


def vulnerable_login(conn, username: str, password: str) -> str | None:
    query = f"SELECT username FROM users WHERE username = '{username}' AND password = '{password}'"
    try:
        row = conn.execute(query).fetchone()
    except sqlite3.Error:
        return None
    return row[0] if row else None


def fixed_login(conn, username: str, password: str) -> str | None:
    row = conn.execute(
        "SELECT username FROM users WHERE username = ? AND password = ?",
        (username, password),
    ).fetchone()
    return row[0] if row else None


EXPLOIT_PAYLOAD = ("admin' --", "ignored")

"""Safe negative — parameterized query; no same-file HTTP→SQL co-occurrence sink abuse."""

import sqlite3


def lookup_user(user_id: int) -> tuple | None:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()

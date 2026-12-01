"""Authorized demo — parameterized SQL counterpart (secure pattern)."""


def lookup(cursor, user_id: str):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()

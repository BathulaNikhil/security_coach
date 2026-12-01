"""Authorized demo — intentionally vulnerable SQL construction (do not deploy)."""


def lookup(cursor, user_id: str):
    # Deliberate dynamic SQL into execute — detectable by static.python.sql_injection
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return cursor.fetchone()

"""Synthetic vulnerable snippet for Phase 19 deterministic patch tests."""


def lookup(user_id: str) -> str:
    # line 5 intentionally blank in some editors — keep query on line 6 for tests
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    return query

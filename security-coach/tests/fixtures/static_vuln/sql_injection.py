# INSECURE — do not use in production
# Fixtures for static.python.sql_injection (Phase 25)


def get_user(cursor, user_id):
    # Sink: concatenate into execute
    cursor.execute("SELECT * FROM users WHERE id = '" + user_id + "'")


def get_user_fstring(cursor, user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")


def get_user_format(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))


def get_user_percent(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = '%s'" % user_id)


def get_user_assigned(cursor, user_id):
    q = f"SELECT * FROM users WHERE id = '{user_id}'"
    cursor.execute(q)


def bulk_lookup(cursor, ids):
    # executemany sink with dynamic SQL
    cursor.executemany("DELETE FROM users WHERE id = '" + ids[0] + "'", [])


def build_query_only(user_id):
    # Assignment-only dynamic SQL (LOW confidence — no execute on this statement)
    return f"SELECT * FROM accounts WHERE name = '{user_id}'"

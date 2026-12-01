# SECURE patterns — parameterized / literal SQL (should not FAIL sql_injection)


def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))


def get_user_named(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = :id", {"id": user_id})


def get_user_many(cursor, rows):
    cursor.executemany("INSERT INTO users (id) VALUES (?)", rows)


def literal_only(cursor):
    cursor.execute("SELECT 1")


def fstring_non_sql(msg):
    # Dynamic string but not SQL-ish — should not raise sql_injection
    return f"hello {msg}"

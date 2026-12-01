# INSECURE — do not use in production
def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = '" + user_id + "'")

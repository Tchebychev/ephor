def find_user_unsafe(cursor, user_id):
    # ruleid: sast.py.sql-injection
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")


def find_user_safe(cursor, user_id):
    # ok: sast.py.sql-injection
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

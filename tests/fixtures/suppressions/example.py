# Fixture demonstrating inline suppression syntax and expiration handling.

def suppressed_valid(cursor, query_id):
    # ephor:ignore[sast.py.sql-injection] reason="Reviewed fixture example" expires="2099-01-01"
    cursor.execute(f"SELECT 1 FROM dual WHERE id = {query_id}")


def suppressed_expired(cursor, query_id):
    # ephor:ignore[sast.py.sql-injection] reason="Expired waiver" expires="2020-01-01"
    cursor.execute(f"SELECT 1 FROM dual WHERE id = {query_id}")

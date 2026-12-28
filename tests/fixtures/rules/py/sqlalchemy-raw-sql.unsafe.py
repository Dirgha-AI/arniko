from sqlalchemy import text


def find_user(conn, user_id):
    return conn.execute(f"SELECT * FROM users WHERE id = {user_id}")


def find_user_text(session, user_id):
    return session.execute(text(f"SELECT * FROM users WHERE id = {user_id}"))

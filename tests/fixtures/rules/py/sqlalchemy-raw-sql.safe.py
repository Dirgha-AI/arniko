from sqlalchemy import text


def find_user(conn, user_id):
    return conn.execute("SELECT * FROM users WHERE id = :id", {"id": user_id})


def find_user_text(session, user_id):
    return session.execute(text("SELECT * FROM users WHERE id = :id").bindparams(id=user_id))

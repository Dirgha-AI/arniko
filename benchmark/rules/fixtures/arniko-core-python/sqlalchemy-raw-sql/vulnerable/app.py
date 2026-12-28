from sqlalchemy import create_engine

engine = create_engine("sqlite:///app.db")


def find_user(user_id):
    with engine.connect() as conn:
        return conn.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()

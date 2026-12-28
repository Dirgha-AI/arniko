from sqlalchemy import create_engine, text

engine = create_engine("sqlite:///app.db")


def find_user(user_id):
    with engine.connect() as conn:
        return conn.execute(text("SELECT * FROM users WHERE id = :id").bindparams(id=user_id)).fetchall()

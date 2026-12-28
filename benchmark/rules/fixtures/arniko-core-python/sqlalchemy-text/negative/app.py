import sqlalchemy as sa
from sqlalchemy import create_engine, text

engine = create_engine("sqlite:///app.db")


def count_rows(table):
    with engine.connect() as conn:
        return conn.execute(text(f"SELECT count(*) FROM {sa.Identifier(table)}")).fetchone()

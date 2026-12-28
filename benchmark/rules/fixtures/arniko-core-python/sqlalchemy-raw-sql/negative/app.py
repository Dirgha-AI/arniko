import sqlalchemy as sa
from sqlalchemy import create_engine

engine = create_engine("sqlite:///app.db")


def count_rows(table):
    with engine.connect() as conn:
        return conn.execute(f"SELECT count(*) FROM {sa.Identifier(table)}").fetchone()

"""N1. Schema/migration chưa hiện thực. Xem ERD và invariant trong docs."""
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


def create_database():
    raise NotImplementedError("N1: SQLite WAL, migration, transactions và encryption")

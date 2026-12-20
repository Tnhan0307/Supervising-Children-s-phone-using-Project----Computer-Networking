from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from uuid import UUID, uuid4
from sqlalchemy import Uuid, ForeignKey, create_engine, Engine, event


class Base(DeclarativeBase):
    pass

class ParentRow(Base):
    __tablename__ = "parents"
    parent_id: Mapped[UUID] = mapped_column(Uuid(), primary_key = True, default = uuid4)
    username: Mapped[str] = mapped_column(unique = True)
    password_hash: Mapped[str] 


class ChildRow(Base):
    __tablename__ = "children"
    parent_id: Mapped[UUID] = mapped_column(
        ForeignKey("parents.parent_id")
    )
    child_id: Mapped[UUID] = mapped_column(Uuid(), primary_key = True, default = uuid4)
    display_name: Mapped[str]


class DeviceRow(Base):
    __tablename__ = "devices"
    device_id: Mapped[UUID] = mapped_column(Uuid(), primary_key = True, default = uuid4)
    child_id: Mapped[UUID] = mapped_column(
        ForeignKey("children.child_id")
    )
    display_name: Mapped[str]


def enable_foreign_keys(dbapi_connection, connection_record):
    cursor = dbapi_connection.execute("PRAGMA foreign_keys = ON")
    cursor.close()

def create_database(database_url: str = "sqlite:///:memory:"):
    #raise NotImplementedError("N1: SQLite WAL, migration, transactions và encryption")

    engine = create_engine(database_url)
    event.listen(engine, "connect", enable_foreign_keys)
    session_factory = sessionmaker(bind = engine)


    return engine, session_factory


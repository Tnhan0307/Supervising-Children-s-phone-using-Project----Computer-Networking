"""Versioned SQL migrations with an explicit, serialized SQLite transaction.

The SQL lives in server/migrations/. PRAGMA user_version commits together with
schema and backfill. No migration is executed when this module is imported.
"""

import argparse
from pathlib import Path
import re
from sqlite3 import complete_statement
from uuid import UUID

from sqlalchemy import CheckConstraint, UniqueConstraint, inspect
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from server.database import Base, StorageError, create_database


MIGRATIONS_DIRECTORY = Path(__file__).resolve().parent
MIGRATIONS = ((1, "001_initial_schema.sql"), (2, "002_n1_storage.sql"),
              (3, "003_deletion_active_devices.sql"))
LATEST_VERSION = MIGRATIONS[-1][0]
EXPECTED_TRIGGERS = {
    "event_envelopes_generation_insert", "event_envelopes_generation_update",
    "child_requests_generation_insert", "child_requests_generation_update",
    "deletion_complete_insert", "deletion_complete_update",
    "policy_version_monotonic", "policy_version_counter",
    "policy_revision_identity",
}


class MigrationError(RuntimeError):
    """Schema mismatch with a message containing no database values."""


def _statements(script: str):
    # complete_statement understands quoted semicolons, SQL comments and triggers.
    statement = ""
    for character in script:
        statement += character
        if character == ";" and complete_statement(statement):
            yield statement
            statement = ""
    if statement.strip():
        # SQLite accepts a final statement without ';' and comment-only text.
        yield statement


def _unique_columns(schema, table):
    constraints = schema.get_unique_constraints(table)
    indexes = [index for index in schema.get_indexes(table) if index.get("unique")]
    return {tuple(item["column_names"]) for item in constraints + indexes}


def _foreign_keys(schema, table):
    return {
        (tuple(key["constrained_columns"]), key["referred_table"], tuple(key["referred_columns"]))
        for key in schema.get_foreign_keys(table)
    }


def _affinity(type_name):
    name = str(type_name).upper()
    if "INT" in name:
        return "INTEGER"
    if any(token in name for token in ("CHAR", "CLOB", "TEXT")):
        return "TEXT"
    if "BLOB" in name or not name:
        return "BLOB"
    if any(token in name for token in ("REAL", "FLOA", "DOUB")):
        return "REAL"
    return "NUMERIC"


def _validate_columns(schema, table, expected, primary_key):
    actual = {column["name"]: column for column in schema.get_columns(table)}
    if set(actual) != set(expected):
        raise MigrationError(f"Các cột của bảng {table} không khớp phiên bản schema.")
    for name, (type_name, nullable) in expected.items():
        if _affinity(actual[name]["type"]) != _affinity(type_name) or actual[name]["nullable"] != nullable:
            raise MigrationError(f"Kiểu hoặc NOT NULL của {table}.{name} không khớp schema.")
    if schema.get_pk_constraint(table)["constrained_columns"] != primary_key:
        raise MigrationError(f"Khóa chính của bảng {table} không khớp schema.")


def _validate_initial_schema(connection):
    schema = inspect(connection)
    columns = {
        "parents": {"parent_id": "CHAR(32)", "username": "VARCHAR", "password_hash": "VARCHAR"},
        "children": {"child_id": "CHAR(32)", "parent_id": "CHAR(32)", "display_name": "VARCHAR"},
        "devices": {"device_id": "CHAR(32)", "child_id": "CHAR(32)", "display_name": "VARCHAR"},
    }
    if set(schema.get_table_names()) != set(columns):
        raise MigrationError("Database cũ cần đúng ba bảng parents, children, devices của migration 001.")
    for table, names in columns.items():
        key = {"parents": "parent_id", "children": "child_id", "devices": "device_id"}[table]
        _validate_columns(schema, table, {name: (kind, False) for name, kind in names.items()}, [key])
    if ("username",) not in _unique_columns(schema, "parents"):
        raise MigrationError("Bảng parents thiếu username unique.")
    for table, key, parent in (("children", "parent_id", "parents"), ("devices", "child_id", "children")):
        if ((key,), parent, (key,)) not in _foreign_keys(schema, table):
            raise MigrationError(f"Bảng {table} thiếu khóa ngoại {key}.")
    for table in ("children", "devices"):
        if ("display_name",) in _unique_columns(schema, table):
            raise MigrationError(f"display_name của bảng {table} phải cho phép trùng.")


def validate_schema(connection: Connection):
    """Check every mapped table, column, key and index before accepting version 2."""
    schema = inspect(connection)
    if set(schema.get_table_names()) != set(Base.metadata.tables):
        raise MigrationError("Danh sách bảng không khớp schema N1 phiên bản 2.")
    for table in Base.metadata.sorted_tables:
        columns = {column.name: (column.type.compile(dialect=connection.dialect), column.nullable) for column in table.columns}
        _validate_columns(schema, table.name, columns, list(table.primary_key.columns.keys()))
        actual_keys = _foreign_keys(schema, table.name)
        for key in table.foreign_key_constraints:
            expected = (
                tuple(element.parent.name for element in key.elements),
                next(iter(key.elements)).column.table.name,
                tuple(element.column.name for element in key.elements),
            )
            if expected not in actual_keys:
                raise MigrationError(f"Bảng {table.name} thiếu khóa ngoại đã khai báo.")
        uniques = _unique_columns(schema, table.name)
        for key in table.constraints:
            if isinstance(key, UniqueConstraint) and tuple(key.columns.keys()) not in uniques:
                raise MigrationError(f"Bảng {table.name} thiếu unique constraint.")
        actual_checks = {
            re.sub(r"\s+", "", item["sqltext"]).lower()
            for item in schema.get_check_constraints(table.name)
        }
        for constraint in table.constraints:
            if isinstance(constraint, CheckConstraint):
                expected = re.sub(r"\s+", "", str(constraint.sqltext)).lower()
                if expected not in actual_checks:
                    raise MigrationError(f"Bảng {table.name} thiếu CHECK constraint.")
        indexes = {index["name"]: tuple(index["column_names"]) for index in schema.get_indexes(table.name)}
        if any(indexes.get(index.name) != tuple(index.columns.keys()) for index in table.indexes):
            raise MigrationError(f"Bảng {table.name} thiếu index truy vấn.")
    if connection.exec_driver_sql("PRAGMA foreign_key_check").first() is not None:
        raise MigrationError("Database có bản ghi vi phạm khóa ngoại.")
    triggers = set(connection.exec_driver_sql("SELECT name FROM sqlite_schema WHERE type = 'trigger'").scalars())
    if not EXPECTED_TRIGGERS <= triggers:
        raise MigrationError("Database thiếu trigger bảo vệ generation hoặc policy version.")


def _backfill_legacy(connection):
    # Existing enrollment/consent timestamps remain NULL: historical consent is unknown.
    cipher = connection.dialect.ogk_storage_cipher
    for table, key in (("children", "child_id"), ("devices", "device_id")):
        for row_id, display_name in connection.exec_driver_sql(f"SELECT {key}, display_name FROM {table}").all():
            encrypted = cipher.encrypt(display_name, f"{table}.display_name")
            connection.exec_driver_sql(f"UPDATE {table} SET display_name = ? WHERE {key} = ?", (encrypted, row_id))


def _normalize_legacy_ids(connection):
    connection.exec_driver_sql("PRAGMA defer_foreign_keys = ON")
    for table, columns in (
        ("parents", ("parent_id",)), ("children", ("child_id", "parent_id")), ("devices", ("device_id", "child_id")),
    ):
        for column in columns:
            values = connection.exec_driver_sql(f"SELECT DISTINCT {column} FROM {table}").scalars().all()
            for value in values:
                try:
                    normalized = UUID(value).hex
                except (ValueError, TypeError, AttributeError):
                    raise MigrationError(f"UUID cũ không hợp lệ trong {table}.{column}.") from None
                if normalized != value:
                    connection.exec_driver_sql(f"UPDATE {table} SET {column} = ? WHERE {column} = ?", (normalized, value))


def run_migrations(engine: Engine, *, migrations_directory: Path = MIGRATIONS_DIRECTORY) -> int:
    try:
        with engine.connect().execution_options(sqlite_transaction_mode="IMMEDIATE") as connection:
            with connection.begin():
                if connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() != 1:
                    raise MigrationError("SQLite chưa bật kiểm tra khóa ngoại.")
                version = connection.exec_driver_sql("PRAGMA user_version").scalar_one()
                if not 0 <= version <= LATEST_VERSION:
                    raise MigrationError(f"Schema version {version} mới hơn phiên bản được hỗ trợ {LATEST_VERSION}.")
                tables = inspect(connection).get_table_names()
                if version in (0, 1) and tables:
                    _validate_initial_schema(connection)
                    _normalize_legacy_ids(connection)
                    version = 1
                elif version == 1:
                    raise MigrationError("Schema version 1 bị thiếu các bảng ban đầu.")
                for next_version, filename in MIGRATIONS:
                    if next_version > version:
                        script = (Path(migrations_directory) / filename).read_text(encoding="utf-8-sig")
                        for statement in _statements(script):
                            connection.exec_driver_sql(statement)
                        if next_version == 2:
                            _backfill_legacy(connection)
                        version = next_version
                validate_schema(connection)
                connection.exec_driver_sql(f"PRAGMA user_version = {version}")
        return version
    except (SQLAlchemyError, OSError):
        raise MigrationError("Migration thất bại. Transaction đã hoàn tác; kiểm tra script, schema và quyền truy cập DB.") from None


def main():
    parser = argparse.ArgumentParser(description="Nâng cấp SQLite OpenGuard Kids bằng migration SQL.")
    parser.add_argument("--database", required=True, type=Path, help="Đường dẫn file SQLite.")
    args = parser.parse_args()
    engine = None
    try:
        engine, _ = create_database(f"sqlite:///{args.database.resolve().as_posix()}")
        version = run_migrations(engine)
    except (MigrationError, StorageError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    finally:
        if engine is not None:
            engine.dispose()
    print(f"SQLite đã ở schema version {version}.")


if __name__ == "__main__":
    main()

"""Create local lab accounts and linked records in a migrated SQLite database."""

import argparse
from getpass import GetPassWarning, getpass
from hashlib import scrypt
import os
from pathlib import Path
from secrets import token_bytes
from uuid import NAMESPACE_URL, uuid5
import warnings

from sqlalchemy import inspect, or_, select
from sqlalchemy.exc import SQLAlchemyError

from server.database import ChildRow, DeviceRow, ParentRow, create_database


FAMILIES = ("a", "b")
REQUIRED_TABLES = {"parents", "children", "devices"}


def _demo_id(family, record):
    return uuid5(NAMESPACE_URL, f"urn:openguard-kids:seed:{family}:{record}")


def _password_hash(family, username):
    variable = f"OGK_SEED_PASSWORD_{family.upper()}"
    password = os.environ.get(variable)
    if password is None:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass(f"Mật khẩu cho {username} (ít nhất 10 ký tự): ")
    if not 10 <= len(password) <= 1024:
        raise ValueError(f"Mật khẩu cho {username} phải có từ 10 đến 1024 ký tự.")

    n, r, p = 2**17, 8, 1
    salt = token_bytes(16)
    digest = scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=32,
        maxmem=256 * 1024**2,
    )
    return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"


def seed_demo(session_factory):
    with session_factory.begin() as session:
        new_parents = []
        for family in FAMILIES:
            parent_id = _demo_id(family, "parent")
            username = f"demo_parent_{family}"
            parent = session.scalar(
                select(ParentRow).where(
                    or_(ParentRow.parent_id == parent_id, ParentRow.username == username)
                )
            )
            if parent is None:
                new_parents.append(
                    ParentRow(
                        parent_id=parent_id,
                        username=username,
                        password_hash=_password_hash(family, username),
                    )
                )
            elif parent.parent_id != parent_id or parent.username != username:
                raise ValueError(f"Tài khoản {username} trùng với bản ghi có sẵn.")

        session.add_all(new_parents)
        session.flush()

        for family in FAMILIES:
            parent_id = _demo_id(family, "parent")
            child_id = _demo_id(family, "child")
            label = family.upper()

            child = session.get(ChildRow, child_id)
            if child is None:
                session.add(
                    ChildRow(child_id=child_id, parent_id=parent_id, display_name=f"Bé {label} (Lab)")
                )
                session.flush()
            elif child.parent_id != parent_id:
                raise ValueError(f"Hồ sơ demo {label} đang thuộc một phụ huynh khác.")

            for kind, name in (("laptop", "Laptop"), ("desktop", "Máy bàn")):
                device_id = _demo_id(family, kind)
                device = session.get(DeviceRow, device_id)
                if device is None:
                    session.add(
                        DeviceRow(
                            device_id=device_id,
                            child_id=child_id,
                            display_name=f"{name} {label} (Lab)",
                        )
                    )
                elif device.child_id != child_id:
                    raise ValueError(f"Thiết bị demo {name} {label} đang thuộc một hồ sơ khác.")


def main():
    parser = argparse.ArgumentParser(description="Nạp dữ liệu demo Người 1 vào SQLite lab.")
    parser.add_argument("--database", required=True, type=Path, help="File SQLite đã chạy migration.")
    args = parser.parse_args()
    db_path = args.database.resolve()
    if not db_path.is_file():
        parser.error(f"Không thấy file DB {db_path}. Hãy chạy migration trước.")

    engine, session_factory = create_database(f"sqlite:///{db_path.as_posix()}")
    try:
        missing_tables = REQUIRED_TABLES - set(inspect(engine).get_table_names())
        if missing_tables:
            parser.error("DB chưa chạy đủ migration. Thiếu bảng " + ", ".join(sorted(missing_tables)))

        seed_demo(session_factory)
    except (EOFError, GetPassWarning):
        parser.exit(1, "Không đọc được mật khẩu ẩn. Có thể dùng OGK_SEED_PASSWORD_A và OGK_SEED_PASSWORD_B.\n")
    except KeyboardInterrupt:
        parser.exit(1, "Đã dừng seed.\n")
    except ValueError as exc:
        parser.exit(1, f"Seed dừng. {exc}\n")
    except SQLAlchemyError:
        parser.exit(1, "Không thể ghi dữ liệu demo. Kiểm tra cấu trúc DB hoặc bản ghi xung đột.\n")
    finally:
        engine.dispose()

    print("Đã kiểm tra hoặc tạo hai tài khoản demo_parent_a và demo_parent_b, hai hồ sơ và bốn thiết bị.")


if __name__ == "__main__":
    main()

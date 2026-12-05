# N1 - Migration

Chưa có migration thực. N1 tạo SQLAlchemy models từ ERD, chọn Alembic hoặc migration SQL đánh version và cập nhật quyết định. Phải quản lý transaction, FK/unique, WAL, retention/purge barriers, encryption và seed. N3 không tạo migration thứ hai cho reports. Không dùng Base.metadata.create_all làm thay thế upgrade dữ liệu đã tồn tại.

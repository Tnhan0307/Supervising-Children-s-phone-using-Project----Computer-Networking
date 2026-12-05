"""N2. Chỉ module này được import pywin32/psutil sau khi hiện thực adapter.

Import hiện tại không khóa máy, kết thúc tiến trình, đổi DNS/ACL hay cài service.
"""


def install_service() -> None:
    raise NotImplementedError("N2: cài dịch vụ trong Windows lab đã được đồng ý")


def start_service() -> None:
    raise NotImplementedError("N2: SCM lifecycle, tray presence và DNS rollback")


def uninstall_service() -> None:
    raise NotImplementedError("N2: xác thực phụ huynh, revoke và cleanup")

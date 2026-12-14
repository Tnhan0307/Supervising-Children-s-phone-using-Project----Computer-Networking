from uuid import uuid4
import pytest
from pydantic import ValidationError
from shared.models import ChildRequestInput


def test_reason_trims_text_but_reads_legacy_requests():
    body = dict(request_id=uuid4(), kind="more_time", requested_sec=900)
    assert ChildRequestInput(**body).reason is None
    assert ChildRequestInput(**body, reason="  Làm bài tập  ").reason == "Làm bài tập"


@pytest.mark.parametrize("reason", ["", "   ", "x" * 501])
def test_reason_rejects_blank_or_overlong_input(reason):
    with pytest.raises(ValidationError):
        ChildRequestInput(
            request_id=uuid4(), kind="more_time", requested_sec=900, reason=reason
        )

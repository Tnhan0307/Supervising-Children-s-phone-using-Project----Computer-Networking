import json
from pathlib import Path
import re
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
import pytest

from server.app import create_app
from server.dependencies import get_scoped_session, require_reader
from shared import models
from tests.fixtures.examples import EXAMPLES, ID, PRINCIPAL
from tools.export_contracts import reference_text, validated_examples

ROOT = Path(__file__).parents[2]


@pytest.mark.parametrize("name", sorted(EXAMPLES))
def test_published_example_matches_its_dto(name):
    getattr(models, name).model_validate(EXAMPLES[name])


def test_openapi_and_generated_reference_match_source():
    spec = create_app().openapi()
    assert spec == json.loads((ROOT / "docs/openapi.json").read_text(encoding="utf-8"))
    assert reference_text(spec, validated_examples()) == (ROOT / "docs/API_REFERENCE.md").read_text(encoding="utf-8")


def test_all_business_routes_have_owner_and_auth_contract():
    spec = create_app().openapi()
    for path, operations in spec["paths"].items():
        if path == "/healthz":
            continue
        assert path.startswith("/api/v1/")
        for operation in operations.values():
            contract = operation["x-contract"]
            assert contract["owner"] in {"N1", "N3"}
            assert contract["auth"] in {"public", "parent", "viewer", "device", "reader"}
            assert "501" in operation["responses"]
            assert contract["implemented"] is (contract["owner"] == "N3")


def test_every_business_route_fails_clearly_instead_of_fake_success():
    app = create_app()
    with TestClient(app) as client:
        for path, operations in app.openapi()["paths"].items():
            if path == "/healthz":
                continue
            concrete_path = re.sub(r"{\w+}", ID, path)
            for method, op in operations.items():
                schema = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
                body_name = schema.get("$ref", "").split("/")[-1]
                response = client.request(method.upper(), concrete_path,
                    headers={"Idempotency-Key": ID, "If-Match": '"0"'},
                    params={"start_day": "2026-12-05", "end_day": "2026-12-05"},
                    json=EXAMPLES.get(body_name))
                assert response.status_code == 501, (path, method, response.text)
                assert response.json()["error"]["code"] == "NOT_IMPLEMENTED"


def test_validation_error_does_not_echo_password():
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/auth/login", json={"username": "fixture", "password": "short"}, headers={"Idempotency-Key": ID})
    assert response.status_code == 422
    assert "short" not in response.text
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_report_auth_dependency_stops_aggregation_when_unimplemented():
    with patch("server.reporting.aggregate_report") as aggregate:
        with TestClient(create_app()) as client:
            response = client.get(f"/api/v1/children/{ID}/reports", params={"start_day":"2026-12-05","end_day":"2026-12-05"})
    assert response.status_code == 501
    aggregate.assert_not_called()


def test_scoped_session_boundary_stops_report_before_query():
    # Chỉ chứng minh dependency boundary, không kiểm chứng auth/DB/IDOR thật.
    app = create_app()
    app.dependency_overrides[require_reader] = lambda: models.Principal.model_validate(PRINCIPAL)

    def denied_session():
        raise HTTPException(status_code=404, detail="fixture scope denied")

    app.dependency_overrides[get_scoped_session] = denied_session
    with patch("server.reporting.aggregate_report") as aggregate:
        with TestClient(app) as client:
            response = client.get(f"/api/v1/children/{ID}/reports", params={"start_day":"2026-12-05","end_day":"2026-12-05"})
    assert response.status_code == 404
    models.ErrorResponse.model_validate(response.json())
    aggregate.assert_not_called()


def test_websocket_stub_refuses_connection():
    with TestClient(create_app()) as client:
        with pytest.raises(WebSocketDisconnect) as caught:
            with client.websocket_connect(f"/api/v1/devices/{ID}/commands/ws"):
                pytest.fail("WebSocket nghiệp vụ chưa làm phải bị từ chối")
    assert caught.value.code == 1008

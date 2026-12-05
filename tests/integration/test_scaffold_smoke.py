import asyncio
import importlib

from fastapi.testclient import TestClient
import pytest

from agent.runtime import AgentRuntime
from server.app import create_app
from shared import models
from tests.fakes import FakeClock, FakeTransport
from tests.fixtures.examples import EXAMPLES, ID


def test_schemas_fake_transport_and_service_wiring_without_os_actions():
    policy = models.SignedPolicy.model_validate(EXAMPLES["SignedPolicy"])
    receipt = models.BatchReceipt.model_validate(EXAMPLES["BatchReceipt"])
    batch = models.EventBatch.model_validate(EXAMPLES["EventBatch"])
    clock = FakeClock()
    transport = FakeTransport(policies=[policy], receipts=[receipt])
    runtime = AgentRuntime(clock, transport)
    clock.advance(60)
    assert runtime.clock.monotonic_sec() == 60
    assert asyncio.run(transport.fetch_policy(ID)) == policy
    assert asyncio.run(transport.send_events(ID, batch)) == receipt
    assert transport.sent_batches == [(ID, batch)]
    with pytest.raises(NotImplementedError, match="N2"):
        runtime.apply_policy(policy.payload)


def test_app_factory_health_docs_and_imports_have_no_os_activation():
    for module in ["agent.windows", "agent.ipc", "agent.dns", "agent.path_proxy", "dashboard.tray", "dashboard.web"]:
        importlib.import_module(module)
    with TestClient(create_app()) as client:
        health = client.get("/healthz")
        assert health.json() == {"status": "scaffold_only", "business_ready": False}
        assert client.get("/docs").status_code == 200
        assert client.get("/openapi.json").status_code == 200

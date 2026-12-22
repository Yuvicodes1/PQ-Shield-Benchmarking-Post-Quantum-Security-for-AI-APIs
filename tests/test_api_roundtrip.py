"""End-to-end protected transaction through every configuration's server,
driven by the same client function the benchmarks use
(api.secure_client.secure_predict_transaction): handshake, key establishment,
AEAD request, signed and encrypted response, signature verification, and
decryption of a valid prediction."""

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from api.secure_app import build_app
from api.secure_client import secure_predict_transaction
from crypto.registry import CONFIG_NAMES


@pytest.mark.parametrize("config_name", CONFIG_NAMES)
def test_protected_transaction_round_trip(config_name, monkeypatch):
    monkeypatch.delenv("PQ_SHIELD_AUTH_HANDSHAKE", raising=False)
    app = build_app(config_name)

    async def run() -> dict:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await secure_predict_transaction(client, "http://test", config_name, {"input": [0.0] * 64})

    with TestClient(app):  # runs the app's startup (model loading) for the ASGI transport
        row = asyncio.run(run())

    assert row["error"] is None, row["error"]
    assert row["valid_signature"] is True
    assert 0 <= row["prediction"] <= 9
    assert row["signature_bytes"] > 0 and row["kex_blob_bytes"] > 0

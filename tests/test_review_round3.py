"""Third review round: merged terminal records, the AEAD-only streaming
baseline, and the corrected exposure / release-delay metrics.

End-to-end tests run the real /secure/predict/stream endpoint in process
(httpx ASGI transport, synthetic backend with no token delay), so the server
lookahead, the wire format, and the client's verification all take part.
"""

import asyncio
import math

import httpx
import pytest

from api.secure_app import build_app
from api.secure_streaming_client import run_streaming_transaction
from crypto.registry import get_client_crypto, get_server_crypto
from crypto.streaming import (
    HashChainClientState,
    get_server_strategy,
    verify_aead_seq_chunk,
    verify_hash_chain_chunk,
    verify_per_chunk,
)
from model.streaming_backends import registry as backend_registry


@pytest.fixture(autouse=True)
def _fast_synthetic(monkeypatch):
    monkeypatch.setenv("PQ_SHIELD_STREAMING_BACKEND", "synthetic")
    monkeypatch.setenv("PQ_SHIELD_SYNTHETIC_TOKENS_PER_SEC", "0")
    backend_registry.reset_backend_cache()
    yield
    backend_registry.reset_backend_cache()


def _run(config: str, strategy: str, max_tokens: int, chunk: int = 5, k: int | None = None,
         merge: bool = False) -> dict:
    app = build_app(config)

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            return await run_streaming_transaction(c, "http://t", config, "prompt", strategy,
                                                   chunk_size_tokens=chunk, max_tokens=max_tokens,
                                                   checkpoint_interval=k, merge_final=merge)
    return asyncio.run(go())


def _expected_sigs(n: int, strategy: str, k: int | None, merge: bool) -> int:
    if strategy == "per_chunk":
        return n if merge else n + 1
    if strategy == "aead_seq":
        return 0
    if not k:
        return 1
    return math.ceil(n / k) if merge else n // k + 1


@pytest.mark.parametrize("config", ["hybrid", "full_pqc"])
@pytest.mark.parametrize("strategy,k", [("per_chunk", None), ("hash_chain", None), ("hash_chain", 1),
                                        ("hash_chain", 4), ("hash_chain", 5), ("aead_seq", None)])
@pytest.mark.parametrize("merge", [False, True])
@pytest.mark.parametrize("max_tokens", [100, 103])  # 20 full chunks; 21 with a partial last chunk
def test_streams_verify_and_signature_counts_match_model(config, strategy, k, merge, max_tokens):
    m = _run(config, strategy, max_tokens, k=k, merge=merge)
    assert m["error"] is None, m["error"]
    assert m["stream_fully_verified"] is True
    n = math.ceil(max_tokens / 5)
    assert m["n_chunks"] == n and m["n_tokens"] == max_tokens
    assert m["n_signatures"] == _expected_sigs(n, strategy, k, merge)
    assert m["sse_bytes"] > m["payload_ciphertext_bytes"] > 0


@pytest.mark.parametrize("merge", [False, True])
def test_display_exposure_definitions(merge):
    n = 20
    assert _run("hybrid", "per_chunk", 100, merge=merge)["exposure_display_chunks"] == 0
    assert _run("hybrid", "aead_seq", 100, merge=merge)["exposure_display_chunks"] == 0
    assert _run("hybrid", "hash_chain", 100, k=5, merge=merge)["exposure_display_chunks"] == 4
    # plain chain: everything is shown before the terminal record -- or all but
    # the last chunk, which carries the merged terminal signature
    assert _run("hybrid", "hash_chain", 100, merge=merge)["exposure_display_chunks"] == (n - 1 if merge else n)


def test_legacy_metric_counts_the_carrier_chunk():
    m = _run("hybrid", "per_chunk", 100)
    assert m["max_unverified_chunks"] == 1 and m["exposure_display_chunks"] == 0
    assert m["ttfvt_ms"] is not None and m["ttfvt_ms"] >= m["ttft_ms"] - 1e-6


def test_buffer_and_sign_has_no_exposure():
    m = _run("full_pqc", "buffer_and_sign", 50)
    assert m["stream_fully_verified"] and m["exposure_display_chunks"] == 0 and m["n_signatures"] == 1


# ---------------------------------------------------------------- attacks on the new constructions

def _session(config="hybrid"):
    server, client = get_server_crypto(config), get_client_crypto(config)
    b = server.new_handshake()
    est = client.establish(b.kex_public_key)
    key, _ = server.accept(b.handshake_id, est.kex_blob)
    return server, client, b, key


def test_per_chunk_final_flag_cannot_be_forged_or_stripped():
    server, client, b, key = _session()
    s = get_server_strategy("per_chunk", server, b.handshake_id, key, merge_final=True)
    rows = [s.add_chunk(f"c{i}".encode(), i, is_last=(i == 3)) for i in range(4)]
    assert s.finalize(4) is None and rows[-1]["final"]
    # attacker marks an ordinary chunk as the last one (truncation)
    forged = dict(rows[1], final=True)
    assert not verify_per_chunk(forged, 1, key, b.sig_public_key, client, b.handshake_id)["signature_valid"]
    # attacker strips the flag from the real last chunk
    stripped = {k: v for k, v in rows[3].items() if k != "final"}
    assert not verify_per_chunk(stripped, 3, key, b.sig_public_key, client, b.handshake_id)["signature_valid"]


def test_hash_chain_merged_final_rejects_truncation_and_flag_games():
    server, client, b, key = _session("full_pqc")
    s = get_server_strategy("hash_chain", server, b.handshake_id, key, checkpoint_interval=2, merge_final=True)
    rows = [s.add_chunk(f"c{i}".encode(), i, is_last=(i == 5)) for i in range(6)]
    assert [bool(r["signature"]) for r in rows] == [False, True, False, True, False, True]
    assert rows[-1]["final"] and s.finalize(6) is None

    def run(seq, k=2):
        st = HashChainClientState(b.handshake_id, checkpoint_interval=k)
        return [verify_hash_chain_chunk(r, st, key, b.sig_public_key, client) for r in seq]

    res = run(rows)
    assert res[-1]["final"] and res[-1]["final_valid"]
    # the FIN signature moved onto an earlier chunk does not verify there
    moved = rows[:3] + [dict(rows[3], signature=rows[5]["signature"], final=True, n_chunks=6)]
    assert run(moved)[-1]["final_valid"] is False
    # flag stripped: the FIN signature is then checked as a checkpoint and fails
    stripped = rows[:5] + [{k: v for k, v in rows[5].items() if k not in ("final", "n_chunks")}]
    last = run(stripped)[-1]
    assert last["checkpoint"] and last["checkpoint_valid"] is False


def test_aead_seq_rejects_reorder_and_foreign_session():
    server, client, b, key = _session()
    s = get_server_strategy("aead_seq", server, b.handshake_id, key)
    rows = [s.add_chunk(f"c{i}".encode(), i) for i in range(3)]
    assert verify_aead_seq_chunk(rows[0], 0, key, b.handshake_id)["aead_ok"]
    # reordered: chunk 2 delivered where chunk 1 is expected
    assert not verify_aead_seq_chunk(dict(rows[2], index=1), 1, key, b.handshake_id)["aead_ok"]
    # replayed under another session's context (same key, different handshake id)
    assert not verify_aead_seq_chunk(rows[0], 0, key, "another-handshake")["aead_ok"]

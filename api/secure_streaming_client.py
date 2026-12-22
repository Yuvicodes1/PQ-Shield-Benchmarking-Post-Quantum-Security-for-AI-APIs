"""Client-side counterpart to api/secure_app.py's /secure/predict/stream.

Performs the same handshake + establish as api/secure_client.py's
non-streaming transaction, then consumes the SSE response and applies
whichever verification logic matches the chosen strategy
(crypto/streaming.py). Returns a flat metrics dict suitable for a CSV row,
mirroring api/secure_client.py's non-streaming return shape where the two
overlap (config, handshake_ms, error) and adding streaming-specific fields
(ttft_ms, n_chunks, total_signature_bytes, all_valid, in_order fields, etc).

RECEIPT, VERIFICATION, AND RELEASE
----------------------------------
For every chunk the client (1) receives the SSE event, (2) verifies whatever
signature the event carries -- per-chunk signature, checkpoint, or merged
terminal record -- against its own recomputed state, and only then (3)
decrypts it. A chunk is *covered* once a verified signature commits to it:
a chunk that carries its own signature is covered on arrival; any other
chunk waits for the next checkpoint or the terminal record. Two release
policies follow, and both are recorded:

  display-on-decrypt  (a human reading along) every chunk is shown as soon
      as it is decrypted. Exposure = the most chunks shown while not yet
      covered (`exposure_display_chunks`). Per-chunk signing: 0. Hash chain
      with checkpoints every k chunks: k - 1. Plain hash chain: n.
  verify-then-release (an agent, or anything acted upon) a chunk is
      released only once covered. Nothing unverified is ever released; the
      price is delay: `max_release_delay_ms` / `mean_release_delay_ms` (how
      long a decrypted chunk waits for coverage) and `ttfvt_ms` (time to the
      first verified, releasable chunk).

`max_unverified_chunks` is the metric reported in earlier result files: the
backlog at the moment of coverage *including* the chunk that carried the
signature, so it reads 1 for per-chunk signing although that chunk was
verified before it was decrypted. It is kept only so old and new runs can be
compared.

Wire bytes: `handshake_bytes` (handshake response body), `request_bytes`
(encrypted request body), and `sse_bytes` (the whole SSE response body,
including "data:" framing, base64 and JSON encoding, and the done event);
HTTP headers and TCP/IP framing are not counted.
"""

from __future__ import annotations

import json
import time

import httpx

from api.secure_client import _b64d, _b64e
from crypto.aead import aead_encrypt
from crypto.registry import get_client_crypto
from crypto.streaming import (
    HashChainClientState,
    verify_aead_seq_chunk,
    verify_aead_seq_final,
    verify_buffer_and_sign_final,
    verify_hash_chain_chunk,
    verify_hash_chain_final,
    verify_per_chunk,
    verify_per_chunk_final,
)


async def _iter_sse_data(resp: httpx.Response, counter: dict):
    """Yields each SSE `data:` payload (parsed JSON) and counts raw body bytes."""
    buf = b""
    async for raw in resp.aiter_bytes():
        counter["sse_bytes"] += len(raw)
        buf += raw
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.startswith(b"data:"):
                yield json.loads(line[5:].strip())
    if buf.startswith(b"data:"):
        yield json.loads(buf[5:].strip())


async def run_streaming_transaction(
    client: httpx.AsyncClient,
    base_url: str,
    config_name: str,
    prompt: str,
    strategy: str,
    chunk_size_tokens: int = 5,
    max_tokens: int = 200,
    checkpoint_interval: int | None = None,
    merge_final: bool = False,
) -> dict:
    """Runs one full streaming transaction and returns a metrics dict.

    `strategy` must be one of crypto.streaming.STRATEGY_NAMES
    ("buffer_and_sign", "per_chunk", "hash_chain", "aead_seq").
    """
    client_crypto = get_client_crypto(config_name)
    metrics: dict = {
        "config": config_name,
        "strategy": strategy,
        "chunk_size_tokens": chunk_size_tokens,
        "max_tokens": max_tokens,
        "merge_final": merge_final,
        "error": None,
        "ttft_ms": None,
        "ttfvt_ms": None,
        "total_ms": None,
        "verified_completion_ms": None,
        "n_chunks": 0,
        "n_tokens": None,
        "total_signature_bytes": 0,
        "total_signing_ms": 0.0,
        "total_verify_ms": 0.0,
        # Thread-CPU time of the same calls. Wall time also counts time the
        # thread waited; CPU time is the work itself (crypto/instrumentation.py).
        "total_signing_cpu_ms": 0.0,
        "total_verify_cpu_ms": 0.0,
        "all_signatures_valid": True,
        "all_aead_ok": True,
        "all_in_order": True,
        "stream_fully_verified": None,
        "reconstructed_bytes": 0,
        "payload_ciphertext_bytes": 0,
        "checkpoint_interval": checkpoint_interval,
        "n_signatures": 0,
        "exposure_display_chunks": 0,
        "max_release_delay_ms": 0.0,
        "mean_release_delay_ms": 0.0,
        "max_unverified_chunks": 0,
        "max_verification_lag_ms": 0.0,
        "handshake_bytes": 0,
        "request_bytes": 0,
        "sse_bytes": 0,
    }
    pending: list[float] = []  # decryption times of decrypted-but-uncovered chunks
    delays: list[float] = []   # per chunk: decryption -> coverage, ms
    t_start = 0.0

    def cover(now: float, carrier: bool) -> None:
        """A verified signature now covers every pending chunk (and, if
        `carrier`, the chunk that carried it, which was verified before
        decryption and so never waits)."""
        metrics["exposure_display_chunks"] = max(metrics["exposure_display_chunks"], len(pending))
        metrics["max_unverified_chunks"] = max(metrics["max_unverified_chunks"], len(pending) + int(carrier))
        for t in pending:
            delays.append((now - t) * 1000)
        if carrier:
            delays.append(0.0)
        if pending:
            metrics["max_verification_lag_ms"] = max(metrics["max_verification_lag_ms"],
                                                     (now - pending[0]) * 1000)
        if (pending or carrier) and metrics["ttfvt_ms"] is None:
            metrics["ttfvt_ms"] = (now - t_start) * 1000
        pending.clear()

    def account(data: dict, result: dict) -> None:
        metrics["total_signature_bytes"] += data.get("signature_bytes", 0) or 0
        metrics["total_signing_ms"] += data.get("sign_ms", 0.0) or 0.0
        metrics["total_signing_cpu_ms"] += data.get("sign_cpu_ms", 0.0) or 0.0
        metrics["total_verify_ms"] += result.get("verify_ms", 0.0)
        metrics["total_verify_cpu_ms"] += result.get("verify_cpu_ms", 0.0)

    try:
        t0 = time.perf_counter()
        hresp = await client.get(f"{base_url}/secure/handshake")
        hresp.raise_for_status()
        metrics["handshake_ms"] = (time.perf_counter() - t0) * 1000
        metrics["handshake_bytes"] = len(hresp.content)
        handshake_json = hresp.json()

        kex_public_key = _b64d(handshake_json["kex_public_key"])
        sig_public_key = _b64d(handshake_json["sig_public_key"])
        handshake_id = handshake_json["handshake_id"]

        est = client_crypto.establish(kex_public_key)
        request_body = {
            "prompt": prompt,
            "strategy": strategy,
            "chunk_size_tokens": chunk_size_tokens,
            "max_tokens": max_tokens,
        }
        if checkpoint_interval is not None:
            request_body["checkpoint_interval"] = checkpoint_interval
        if merge_final:
            request_body["merge_final"] = True

        request_plaintext = json.dumps(request_body).encode()
        req_aead = aead_encrypt(est.session_key, request_plaintext)
        payload = {
            "handshake_id": handshake_id,
            "kex_blob": _b64e(est.kex_blob),
            "nonce": _b64e(req_aead.nonce),
            "ciphertext": _b64e(req_aead.ciphertext),
        }
        metrics["request_bytes"] = len(json.dumps(payload).encode())

        t_start = time.perf_counter()
        chain_state = (HashChainClientState(handshake_id, checkpoint_interval=checkpoint_interval)
                       if strategy == "hash_chain" else None)
        terminal_seen = False  # every strategy ends with a terminal record
        expected_index = 0
        reconstructed = bytearray()
        counter = {"sse_bytes": 0}

        async with client.stream("POST", f"{base_url}/secure/predict/stream", json=payload,
                                  timeout=120.0) as resp:
            if resp.status_code != 200:
                body = await resp.aread()
                metrics["error"] = f"HTTP {resp.status_code}: {body[:200]}"
                return metrics

            async for data in _iter_sse_data(resp, counter):
                kind = data.get("kind")
                if kind is None:  # the trailing "event: done" record
                    metrics["n_tokens"] = data.get("n_tokens")
                    continue
                if metrics["ttft_ms"] is None:
                    metrics["ttft_ms"] = (time.perf_counter() - t_start) * 1000
                if terminal_seen:
                    # Nothing may follow the terminal record: an appended
                    # record means the stream was tampered with.
                    metrics["stream_fully_verified"] = False
                    metrics["error"] = "record after terminal record"
                    break

                if kind == "chunk":
                    metrics["n_chunks"] += 1
                    metrics["payload_ciphertext_bytes"] += len(_b64d(data["ciphertext"])) + 12

                if kind == "chunk" and strategy == "per_chunk":
                    chunk = {
                        "index": data["index"],
                        "nonce": _b64d(data["nonce"]),
                        "ciphertext": _b64d(data["ciphertext"]),
                        "signature": _b64d(data["signature"]),
                        "final": data.get("final", False),
                    }
                    result = verify_per_chunk(chunk, expected_index, est.session_key,
                                               sig_public_key, client_crypto, handshake_id)
                    account(data, result)
                    metrics["all_signatures_valid"] &= result["signature_valid"]
                    metrics["all_aead_ok"] &= bool(result["aead_ok"])
                    metrics["all_in_order"] &= result["in_order"]
                    metrics["n_signatures"] += 1
                    expected_index += 1
                    if result["plaintext"]:
                        reconstructed.extend(result["plaintext"])
                    now = time.perf_counter()
                    if result["signature_valid"] and result["in_order"]:
                        cover(now, carrier=True)
                    else:
                        pending.append(now)
                    if chunk["final"]:
                        terminal_seen = True
                        metrics["stream_fully_verified"] = (
                            data.get("n_chunks") == expected_index and metrics["all_signatures_valid"]
                            and metrics["all_aead_ok"] and metrics["all_in_order"])

                elif kind == "chunk" and strategy == "hash_chain":
                    chunk = {
                        "index": data["index"],
                        "nonce": _b64d(data["nonce"]),
                        "ciphertext": _b64d(data["ciphertext"]),
                        "chain_hash": _b64d(data["chain_hash"]),
                        "signature": _b64d(data["signature"]) if data.get("signature") else None,
                        "final": data.get("final", False),
                        "n_chunks": data.get("n_chunks"),
                    }
                    result = verify_hash_chain_chunk(chunk, chain_state, est.session_key,
                                                     sig_public_key, client_crypto)
                    account(data, result)
                    metrics["all_aead_ok"] &= bool(result["aead_ok"])
                    if result["plaintext"]:
                        reconstructed.extend(result["plaintext"])
                    now = time.perf_counter()
                    if result["final"]:
                        metrics["n_signatures"] += 1
                        terminal_seen = True
                        metrics["all_signatures_valid"] &= result["final_valid"]
                        metrics["stream_fully_verified"] = bool(result["final_valid"] and metrics["all_aead_ok"]
                                                                and metrics["all_signatures_valid"])
                        if result["final_valid"]:
                            cover(now, carrier=True)
                        continue
                    if result["checkpoint_missing"]:
                        metrics["all_signatures_valid"] = False
                    if result["checkpoint"]:
                        metrics["n_signatures"] += 1
                        metrics["all_signatures_valid"] &= result["checkpoint_valid"]
                        if result["checkpoint_valid"]:
                            cover(now, carrier=True)
                            continue
                    pending.append(now)

                elif kind == "chunk" and strategy == "aead_seq":
                    chunk = {"index": data["index"], "nonce": _b64d(data["nonce"]),
                             "ciphertext": _b64d(data["ciphertext"]), "final": data.get("final", False)}
                    result = verify_aead_seq_chunk(chunk, expected_index, est.session_key, handshake_id)
                    metrics["all_aead_ok"] &= bool(result["aead_ok"])
                    metrics["all_in_order"] &= result["in_order"]
                    expected_index += 1
                    if result["plaintext"] is not None:
                        reconstructed.extend(result["plaintext"])
                    now = time.perf_counter()
                    if result["aead_ok"] and result["in_order"]:
                        cover(now, carrier=True)  # covered by the session-key tag, not a signature
                    else:
                        pending.append(now)
                    if chunk["final"]:
                        terminal_seen = True
                        metrics["stream_fully_verified"] = (data.get("n_chunks") == expected_index
                                                            and metrics["all_aead_ok"] and metrics["all_in_order"])

                elif kind == "final_aead":
                    result = verify_aead_seq_final({"n_chunks": data["n_chunks"], "nonce": _b64d(data["nonce"]),
                                                    "ciphertext": _b64d(data["ciphertext"])},
                                                   expected_index, est.session_key, handshake_id)
                    terminal_seen = True
                    metrics["stream_fully_verified"] = (result["stream_fully_verified"] and metrics["all_aead_ok"]
                                                        and metrics["all_in_order"])
                    cover(time.perf_counter(), carrier=False)

                elif kind == "final_buffered":
                    final_chunk = {
                        "nonce": _b64d(data["nonce"]),
                        "ciphertext": _b64d(data["ciphertext"]),
                        "signature": _b64d(data["signature"]),
                    }
                    metrics["payload_ciphertext_bytes"] += len(final_chunk["ciphertext"]) + 12
                    result = verify_buffer_and_sign_final(final_chunk, est.session_key,
                                                            sig_public_key, client_crypto, handshake_id)
                    account(data, result)
                    terminal_seen = True
                    metrics["all_signatures_valid"] &= result["signature_valid"]
                    metrics["all_aead_ok"] &= bool(result["aead_ok"])
                    metrics["n_signatures"] += 1
                    if result["plaintext"]:
                        reconstructed.extend(result["plaintext"])
                    if result["signature_valid"]:
                        cover(time.perf_counter(), carrier=True)  # nothing is shown before this

                elif kind == "final_per_chunk":
                    result = verify_per_chunk_final(
                        {"n_chunks": data["n_chunks"], "signature": _b64d(data["signature"])},
                        expected_index, sig_public_key, client_crypto, handshake_id)
                    account(data, result)
                    metrics["n_signatures"] += 1
                    metrics["stream_fully_verified"] = (
                        result["stream_fully_verified"] and metrics["all_signatures_valid"]
                        and metrics["all_aead_ok"] and metrics["all_in_order"])
                    terminal_seen = True
                    if result["stream_fully_verified"]:
                        cover(time.perf_counter(), carrier=False)

                elif kind == "final_chain":
                    final_chunk = {
                        "final_chain_hash": _b64d(data["final_chain_hash"]),
                        "n_chunks": data["n_chunks"],
                        "signature": _b64d(data["signature"]),
                    }
                    result = verify_hash_chain_final(final_chunk, chain_state, sig_public_key, client_crypto)
                    account(data, result)
                    metrics["stream_fully_verified"] = result["stream_fully_verified"]
                    terminal_seen = True
                    metrics["n_signatures"] += 1
                    if result["stream_fully_verified"]:
                        cover(time.perf_counter(), carrier=False)

                if terminal_seen and metrics["stream_fully_verified"] and metrics["verified_completion_ms"] is None:
                    metrics["verified_completion_ms"] = (time.perf_counter() - t_start) * 1000

        metrics["total_ms"] = (time.perf_counter() - t_start) * 1000
        metrics["sse_bytes"] = counter["sse_bytes"]
        metrics["reconstructed_bytes"] = len(reconstructed)
        metrics["mean_release_delay_ms"] = sum(delays) / len(delays) if delays else 0.0
        metrics["max_release_delay_ms"] = max(delays) if delays else 0.0
        if not terminal_seen:
            # No terminal record arrived: the stream was truncated (or the
            # server misbehaved). Never report such a stream as verified.
            metrics["stream_fully_verified"] = False
        elif metrics["stream_fully_verified"] is None:
            # buffer_and_sign: verified = its single signature and AEAD passed.
            metrics["stream_fully_verified"] = metrics["all_signatures_valid"] and metrics["all_aead_ok"]

    except Exception as exc:
        metrics["error"] = f"{type(exc).__name__}: {exc}"

    return metrics

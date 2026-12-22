"""Streaming-specific active MITM threat: an attacker who silently drops or
reorders one chunk mid-stream.

WHY THIS IS A DIFFERENT EXPERIMENT FROM threats/mitm_experiment.py
--------------------------------------------------------------------
The existing MITM experiment corrupts a byte in the ciphertext or signature
of a single, complete response. For streaming, that same byte-corruption
attack is caught *immediately* by AES-GCM authentication the instant the
tampered chunk arrives -- true in all three signing strategies
(crypto/streaming.py), so it does not differentiate them and re-running it
chunk-by-chunk would not teach anything new.

What *does* differ by strategy is a **sequence-integrity** attack: silently
dropping a chunk, or swapping two chunks' order, without touching any single
chunk's bytes. per_chunk signs `index || nonce || ciphertext`, so a client
tracking the expected index flags this on the very next chunk it receives.
hash_chain deliberately defers its sequence guarantee to the *terminating*
signature (see crypto/streaming.py's module docstring) to amortize signing
cost across the whole stream -- so a drop/reorder attack is invisible to the
client until the stream has already finished arriving. This script measures
exactly that gap: what fraction of the response the client would already
have consumed (and, in a real chat UI, likely already rendered) before the
tamper is caught, per strategy. buffer_and_sign never delivers anything
before the end regardless, so it has no such exposure window by
construction -- included in the results as a qualitative "not applicable",
not a fabricated number.

Usage:
    python -m threats.streaming_mitm_experiment \
        --configs classical,hybrid,full-pqc \
        --strategies per_chunk,hash_chain \
        --attacks drop,reorder \
        --trials 20
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time

import httpx

from api.secure_client import _b64d, _b64e, do_handshake
from bench.orchestrator import REPO_ROOT, SERVER_MODULES, _start_server, _stop_server, _wait_healthy
from crypto.aead import aead_encrypt
from crypto.registry import get_client_crypto
from crypto.streaming import (
    verify_aead_seq_chunk,
    verify_aead_seq_final,
    HashChainClientState,
    verify_hash_chain_chunk,
    verify_hash_chain_final,
    verify_per_chunk,
    verify_per_chunk_final,
)

DEFAULT_PROMPT = (
    "Summarize the key risks of migrating a production API to post-quantum "
    "cryptography, focusing on latency-sensitive workloads."
)

CONFIG_TO_CRYPTO_NAME = {"classical": "classical", "classical-ecdhe": "classical_ecdhe",
                         "hybrid": "hybrid", "hybrid-kex": "hybrid_kex", "full-pqc": "full_pqc",
                         "hybrid-kex-pq": "hybrid_kex_pq"}
ATTACKABLE_STRATEGIES = ["per_chunk", "hash_chain"]  # buffer_and_sign has no intermediate chunks


ATTACKS = ["drop", "reorder", "duplicate", "replay", "truncate"]


async def _collect_stream(client: httpx.AsyncClient, base_url: str, config_name: str, strategy: str,
                          prompt: str, max_tokens: int, chunk_size_tokens: int,
                          checkpoint_interval: int | None, merge_final: bool = False) -> dict:
    """One real protected streaming response, captured whole (as an on-path
    attacker would see it) together with the client's session material."""
    client_crypto = get_client_crypto(config_name)
    handshake_json, _ = await do_handshake(client, base_url)
    est = client_crypto.establish(_b64d(handshake_json["kex_public_key"]))
    request_body = {"prompt": prompt, "strategy": strategy,
                    "chunk_size_tokens": chunk_size_tokens, "max_tokens": max_tokens}
    if checkpoint_interval is not None:
        request_body["checkpoint_interval"] = checkpoint_interval
    if merge_final:
        request_body["merge_final"] = True
    req_aead = aead_encrypt(est.session_key, json.dumps(request_body).encode())
    payload = {"handshake_id": handshake_json["handshake_id"], "kex_blob": _b64e(est.kex_blob),
               "nonce": _b64e(req_aead.nonce), "ciphertext": _b64e(req_aead.ciphertext)}
    chunks: list[dict] = []
    final_event: dict | None = None
    async with client.stream("POST", f"{base_url}/secure/predict/stream", json=payload, timeout=120.0) as resp:
        if resp.status_code != 200:
            raise RuntimeError(f"HTTP {resp.status_code}")
        async for line in resp.aiter_lines():
            if not line.startswith("data:"):
                continue
            data = json.loads(line[len("data:"):].strip())
            kind = data.get("kind")
            if kind == "chunk":
                chunks.append(data)
            elif kind in ("final_buffered", "final_chain", "final_per_chunk", "final_aead"):
                final_event = data
            # else: the trailing "event: done" data line -- not a signed record.
    return {"handshake_id": handshake_json["handshake_id"], "session_key": est.session_key,
            "sig_public_key": _b64d(handshake_json["sig_public_key"]), "client_crypto": client_crypto,
            "chunks": chunks, "final": final_event}


def _mutate(chunks: list[dict], final: dict | None, attack: str, foreign: list[dict] | None):
    """Applies the attack to the captured sequence without forging any record.
    Returns (mutated_chunks, final_event_or_None)."""
    mutated = list(chunks)
    mid = len(mutated) // 2
    if attack == "drop":
        del mutated[mid]
    elif attack == "reorder":
        mutated[mid], mutated[mid + 1] = mutated[mid + 1], mutated[mid]
    elif attack == "duplicate":
        mutated.insert(mid + 1, dict(mutated[mid]))
    elif attack == "replay":
        # a validly signed record from a DIFFERENT session, same position
        mutated[mid] = dict(foreign[min(mid, len(foreign) - 1)])
    elif attack == "truncate":
        # cut the connection two-thirds through: tail chunks and the terminal record never arrive
        return mutated[: max(1, (2 * len(mutated)) // 3)], None
    else:
        raise ValueError(f"Unknown attack {attack!r}. Valid: {ATTACKS}")
    return mutated, final


def replay_through_client(cap: dict, mutated: list[dict], final: dict | None, strategy: str,
                          checkpoint_interval: int | None = None, enforce_schedule: bool = True,
                          details: bool = False):
    """Feeds a (possibly mutated) captured stream through the client's
    incremental verification, exactly as api/secure_streaming_client.py does.
    Returns the position in `mutated` where the client first rejects,
    len(mutated) if only the terminal record (or its absence) reveals the
    attack, or None if the stream is accepted as fully verified.

    With `details=True`, returns (position, covered): `covered` is how many
    chunks a verified signature had covered before the rejection, so
    position - covered chunks were displayed unverified at that moment.

    `enforce_schedule=False` is the v2 client, which did not check that the
    checkpoints it requested actually arrived."""
    hid, key, pk, cc = cap["handshake_id"], cap["session_key"], cap["sig_public_key"], cap["client_crypto"]

    def done(pos, covered):
        return (pos, covered) if details else pos

    # Merged terminal record (merge_final): the last chunk carries it. Any
    # record after it, or a stream without it, is rejected.
    if strategy in ("per_chunk", "aead_seq"):
        expected_index = 0
        for pos, data in enumerate(mutated):
            is_final = bool(data.get("final"))
            chunk = {"index": data["index"], "nonce": _b64d(data["nonce"]),
                     "ciphertext": _b64d(data["ciphertext"]), "final": is_final}
            if strategy == "per_chunk":
                chunk["signature"] = _b64d(data["signature"])
                r = verify_per_chunk(chunk, expected_index, key, pk, cc, hid)
                ok_chunk = r["in_order"] and r["signature_valid"] and bool(r["aead_ok"])
            else:
                r = verify_aead_seq_chunk(chunk, expected_index, key, hid)
                ok_chunk = r["in_order"] and bool(r["aead_ok"])
            expected_index += 1
            if not ok_chunk:
                return done(pos, pos)
            if is_final:
                if pos != len(mutated) - 1:
                    return done(pos + 1, pos + 1)  # records after the terminal one
                return done(None if data.get("n_chunks") == expected_index else len(mutated), len(mutated))
        if strategy == "aead_seq":
            ok = final is not None and verify_aead_seq_final(
                {"n_chunks": final["n_chunks"], "nonce": _b64d(final["nonce"]),
                 "ciphertext": _b64d(final["ciphertext"])}, expected_index, key, hid)["stream_fully_verified"]
            return done(None if ok else len(mutated), len(mutated))
        ok = final is not None and verify_per_chunk_final(
            {"n_chunks": final["n_chunks"], "signature": _b64d(final["signature"])},
            expected_index, pk, cc, hid)["stream_fully_verified"]
        return done(None if ok else len(mutated), len(mutated))

    if strategy == "hash_chain":
        chain_state = HashChainClientState(hid, checkpoint_interval=checkpoint_interval if enforce_schedule else None)
        covered = 0
        for pos, data in enumerate(mutated):
            chunk = {"index": data["index"], "nonce": _b64d(data["nonce"]),
                     "ciphertext": _b64d(data["ciphertext"]), "chain_hash": _b64d(data["chain_hash"]),
                     "signature": _b64d(data["signature"]) if data.get("signature") else None,
                     "final": bool(data.get("final")), "n_chunks": data.get("n_chunks")}
            r = verify_hash_chain_chunk(chunk, chain_state, key, pk, cc)
            if r["final"]:
                if not (bool(r["aead_ok"]) and r["final_valid"]):
                    return done(pos, covered)
                if pos != len(mutated) - 1:
                    return done(pos + 1, pos + 1)
                return done(None, len(mutated))
            if (not bool(r["aead_ok"]) or r["checkpoint_missing"]
                    or (r["checkpoint"] and not r["checkpoint_valid"])):
                return done(pos, covered)
            if r["checkpoint"]:
                covered = pos + 1
        ok = final is not None and verify_hash_chain_final(
            {"final_chain_hash": _b64d(final["final_chain_hash"]), "n_chunks": final["n_chunks"],
             "signature": _b64d(final["signature"])}, chain_state, pk, cc)["stream_fully_verified"]
        return done(None if ok else len(mutated), len(mutated) if ok else covered)

    raise ValueError(f"no intermediate chunks to replay for strategy {strategy!r}")


async def run_trial(
    client: httpx.AsyncClient,
    base_url: str,
    config_name: str,
    strategy: str,
    attack: str,
    prompt: str = DEFAULT_PROMPT,
    max_tokens: int = 60,
    chunk_size_tokens: int = 5,
    checkpoint_interval: int | None = None,
    foreign_chunks: list[dict] | None = None,
) -> dict:
    """One trial: capture a real streaming response, apply `attack` mid-stream
    (drop, reorder, duplicate, cross-session replay, or truncation) exactly
    as an on-path adversary could without forging any record, then replay the
    mutated sequence through the client's incremental verification
    (crypto/streaming.py), recording where -- if anywhere -- it is first
    flagged. Detection "at the end" means only the terminal record (or its
    absence) revealed the attack."""
    result: dict = {
        "config": config_name, "strategy": strategy, "attack": attack, "error": None,
        "n_chunks": None, "detected": None, "detected_mid_stream": None,
        "chunks_before_detection": None, "fraction_delivered_before_detection": None,
        "checkpoint_interval": checkpoint_interval,
    }
    if strategy not in ATTACKABLE_STRATEGIES:
        result["error"] = ("not applicable -- buffer_and_sign has no intermediate chunks to attack; "
                           "it never delivers anything before the end regardless")
        return result

    try:
        cap = await _collect_stream(client, base_url, config_name, strategy, prompt, max_tokens,
                                    chunk_size_tokens, checkpoint_interval)
        if attack == "replay" and not foreign_chunks:
            donor = await _collect_stream(client, base_url, config_name, strategy, prompt, max_tokens,
                                          chunk_size_tokens, checkpoint_interval)
            foreign_chunks = donor["chunks"]
        result["foreign_chunks"] = cap["chunks"]  # handed to the next trial as its replay donor
        result["n_chunks"] = len(cap["chunks"])
        if len(cap["chunks"]) < 3:
            result["error"] = f"stream too short to attack ({len(cap['chunks'])} chunks, need >=3)"
            return result

        mutated, final = _mutate(cap["chunks"], cap["final"], attack, foreign_chunks)
        detected_at = replay_through_client(cap, mutated, final, strategy, checkpoint_interval)

        result["detected"] = detected_at is not None
        result["detected_mid_stream"] = detected_at is not None and detected_at < len(mutated)
        result["chunks_before_detection"] = detected_at if detected_at is not None else len(mutated)
        result["fraction_delivered_before_detection"] = result["chunks_before_detection"] / len(mutated)

    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"

    return result


def summarize(rows: list[dict], config: str, strategy: str, attack: str) -> dict:
    """One summary dict for one (config, strategy, attack) combination,
    matching the shape/spirit of threats/mitm_experiment.py's per-combo
    summaries -- detection_rate as the headline number -- plus the
    streaming-specific fraction_delivered_before_detection_mean, which is
    what actually differs between per_chunk and hash_chain here."""
    valid = [r for r in rows if r.get("error") is None]
    n = len(rows)
    n_valid = len(valid)
    n_detected = sum(1 for r in valid if r.get("detected"))
    n_detected_mid_stream = sum(1 for r in valid if r.get("detected_mid_stream"))
    fractions = [r["fraction_delivered_before_detection"] for r in valid
                 if r.get("fraction_delivered_before_detection") is not None]
    return {
        "config": config, "strategy": strategy, "attack": attack,
        "checkpoint_interval": rows[0].get("checkpoint_interval") if rows else None,
        "n_trials": n, "n_valid_trials": n_valid,
        "detection_rate": (n_detected / n_valid) if n_valid else None,
        "mid_stream_detection_rate": (n_detected_mid_stream / n_valid) if n_valid else None,
        "fraction_delivered_before_detection_mean": (sum(fractions) / len(fractions)) if fractions else None,
    }


async def run_experiment(
    configs: list[str], strategies: list[str], attacks: list[str], trials: int,
    base_url: str, prompt: str = DEFAULT_PROMPT, max_tokens: int = 60, chunk_size_tokens: int = 5,
    checkpoint_interval: int | None = None,
) -> tuple[list[dict], list[dict]]:
    """Runs `trials` repetitions of every (config, strategy, attack) combo
    against an already-running server for that config. Returns
    (raw_rows, summaries) -- the dashboard's live-run button uses this
    directly (it manages the server itself via server_manager); the CLI
    below wraps it with its own start/stop/summary-file-writing per config."""
    raw_rows = []
    summaries = []
    async with httpx.AsyncClient(timeout=60.0) as client:
        for config_name in configs:
            for strategy in strategies:
                combo_attacks = attacks if strategy in ATTACKABLE_STRATEGIES else [attacks[0]]
                for attack in combo_attacks:
                    combo_rows = []
                    n_trials = trials if strategy in ATTACKABLE_STRATEGIES else 1
                    foreign = None  # previous trial's chunks: a different session's records, for replay
                    for _ in range(n_trials):
                        row = await run_trial(
                            client, base_url, config_name, strategy, attack,
                            prompt=prompt, max_tokens=max_tokens, chunk_size_tokens=chunk_size_tokens,
                            checkpoint_interval=checkpoint_interval, foreign_chunks=foreign,
                        )
                        foreign = row.pop("foreign_chunks", None) or foreign
                        combo_rows.append(row)
                    raw_rows.extend(combo_rows)
                    summaries.append(summarize(combo_rows, config_name, strategy, attack))
    return raw_rows, summaries


def main():
    parser = argparse.ArgumentParser(description="PQ-Shield streaming sequence-integrity MITM experiment")
    parser.add_argument("--configs", default="classical,classical-ecdhe,hybrid,hybrid-kex,full-pqc")
    parser.add_argument("--strategies", default="buffer_and_sign,per_chunk,hash_chain")
    parser.add_argument("--attacks", default=",".join(ATTACKS))
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--max-tokens", type=int, default=60)
    parser.add_argument("--chunk-size-tokens", type=int, default=5)
    parser.add_argument("--checkpoint-intervals", default="0",
                        help="hash_chain checkpoint intervals (chunks), comma-separated; 0 = none. "
                             "Non-zero intervals run hash_chain only and write to <output-dir>/checkpoints/")
    parser.add_argument("--output-dir", default=os.path.join(REPO_ROOT, "results", "streaming", "mitm"))
    parser.add_argument("--log-dir", default=os.path.join(REPO_ROOT, "results", "server_logs"))
    args = parser.parse_args()
    checkpoint_intervals = [int(x) or None for x in args.checkpoint_intervals.split(",") if x.strip()]

    configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    strategies = [s.strip() for s in args.strategies.split(",") if s.strip()]
    attacks = [a.strip() for a in args.attacks.split(",") if a.strip()]
    os.makedirs(args.output_dir, exist_ok=True)
    os.makedirs(args.log_dir, exist_ok=True)
    base_url = f"http://127.0.0.1:{args.port}"

    for config_key in configs:
        crypto_name = CONFIG_TO_CRYPTO_NAME[config_key]
        log_path = os.path.join(args.log_dir, f"streaming-mitm-server-{config_key}.log")
        print(f"\n=== Starting server: {config_key} ({SERVER_MODULES[config_key]}) ===", flush=True)
        proc = _start_server(config_key, args.port, log_path)
        try:
            _wait_healthy(base_url)
            print(f"Server healthy (pid={proc.pid}).", flush=True)

            summaries = []
            for k in checkpoint_intervals:
                _, ks = asyncio.run(run_experiment(
                    [crypto_name], strategies if k is None else ["hash_chain"], attacks, args.trials, base_url,
                    max_tokens=args.max_tokens, chunk_size_tokens=args.chunk_size_tokens,
                    checkpoint_interval=k,
                ))
                summaries.extend(ks)
            for s in summaries:
                if s["detection_rate"] is None:
                    print(f"  {s['config']:<10} {s['strategy']:<16} {s['attack']:<8} -> n/a", flush=True)
                else:
                    print(
                        f"  {s['config']:<10} {s['strategy']:<16} {s['attack']:<8} -> "
                        f"detected={s['detection_rate']:.0%} mid_stream={s['mid_stream_detection_rate']:.0%} "
                        f"fraction_delivered_before_detection="
                        f"{s['fraction_delivered_before_detection_mean']:.2f}",
                        flush=True,
                    )
                k = s.get("checkpoint_interval")
                if k is None:
                    out_path = os.path.join(args.output_dir, f"{crypto_name}-{s['strategy']}-{s['attack']}-summary.json")
                else:
                    os.makedirs(os.path.join(args.output_dir, "checkpoints"), exist_ok=True)
                    out_path = os.path.join(args.output_dir, "checkpoints",
                                            f"{crypto_name}-{s['strategy']}-k{k}-{s['attack']}-summary.json")
                with open(out_path, "w") as f:
                    json.dump(s, f, indent=2)
        finally:
            print(f"Stopping server: {config_key}", flush=True)
            _stop_server(proc)
            time.sleep(1.0)


if __name__ == "__main__":
    main()

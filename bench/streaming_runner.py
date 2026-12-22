"""Benchmarks streaming signature overhead across configurations, strategies,
and response sizes -- the experiment that produces the actual numbers behind
the claims in docs/STREAMING.md (e.g. "N tokens per_chunk costs X KB of
signatures vs Y KB for hash_chain").

Unlike bench/orchestrator.py's concurrency sweep, this is deliberately a
low-concurrency, one-transaction-at-a-time sweep: the variable under study
here is response size and signing strategy, not concurrent load. Combining
both in one experiment would confound the two; see docs/STREAMING.md
"Relationship to the main benchmark" for why they are kept separate.

Usage:
    python -m bench.streaming_runner \
        --configs classical,hybrid,full-pqc \
        --strategies buffer_and_sign,per_chunk,hash_chain \
        --max-tokens 50,200,500 \
        --chunk-size-tokens 1,5,20 \
        --repetitions 3

Requires a running server for each configuration on the given port (the
script starts/stops them itself, one at a time, exactly like
bench/orchestrator.py's main sweep).
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import itertools
import json
import os
import random
import time

import subprocess

import httpx

from api.secure_streaming_client import run_streaming_transaction
from bench.netem_proxy import NETWORK_PROFILES
from bench.orchestrator import PYTHON_BIN, REPO_ROOT, SERVER_MODULES, _start_server, _stop_server, _wait_healthy
from bench.runner import new_run_id
from crypto.instrumentation import ResourceSampler
from crypto.streaming import PROTOCOL_VERSION as STREAM_PROTOCOL_VERSION

DEFAULT_PROMPT = (
    "Summarize the key risks of migrating a production API to post-quantum "
    "cryptography, focusing on latency-sensitive workloads."
)

CONFIG_TO_CRYPTO_NAME = {"classical": "classical", "classical-ecdhe": "classical_ecdhe",
                         "hybrid": "hybrid", "hybrid-kex": "hybrid_kex", "full-pqc": "full_pqc",
                         "hybrid-kex-pq": "hybrid_kex_pq"}


def _current_backend() -> str:
    """The server subprocess inherits this process's environment, so this is
    the backend that actually generated the tokens. Read per sweep, not at
    import: the Benchmark Runner page sets the env var after importing this
    module. Recorded per row because results/streaming/ mixes synthetic and
    real-model sweeps, whose TTFT/total-time profiles differ by orders of
    magnitude."""
    return os.environ.get("PQ_SHIELD_STREAMING_BACKEND", "synthetic")

CSV_FIELDS = [
    "run_id", "backend", "config", "strategy", "max_tokens", "chunk_size_tokens", "repetition",
    "handshake_ms", "ttft_ms", "total_ms",
    "n_chunks", "total_signature_bytes", "total_signing_ms", "total_verify_ms",
    "total_signing_cpu_ms", "total_verify_cpu_ms",
    "all_signatures_valid", "all_aead_ok", "all_in_order", "stream_fully_verified",
    "reconstructed_bytes", "checkpoint_interval", "n_signatures",
    "max_unverified_chunks", "max_verification_lag_ms", "protocol_version", "error",
    # third review round: release policies, wire bytes, merged terminal record, network path
    "merge_final", "network_profile", "n_tokens", "ttfvt_ms", "verified_completion_ms",
    "exposure_display_chunks", "max_release_delay_ms", "mean_release_delay_ms",
    "payload_ciphertext_bytes", "handshake_bytes", "request_bytes", "sse_bytes",
]

# A schedule is (strategy, checkpoint interval or None, merge_final).
Schedule = tuple[str, "int | None", bool]


async def _run_one(base_url: str, config_key: str, strategy: str, max_tokens: int,
                    chunk_size_tokens: int, repetition: int, run_id: str, backend: str = "",
                    checkpoint_interval: int | None = None, merge_final: bool = False,
                    prompt: str = DEFAULT_PROMPT, network_profile: str = "localhost") -> dict:
    crypto_name = CONFIG_TO_CRYPTO_NAME[config_key]
    async with httpx.AsyncClient(timeout=120.0) as client:
        metrics = await run_streaming_transaction(
            client, base_url, crypto_name, prompt, strategy,
            chunk_size_tokens=chunk_size_tokens, max_tokens=max_tokens,
            checkpoint_interval=checkpoint_interval, merge_final=merge_final,
        )
    metrics["network_profile"] = network_profile
    metrics["max_tokens"] = max_tokens
    metrics["chunk_size_tokens"] = chunk_size_tokens
    metrics["repetition"] = repetition
    metrics["run_id"] = run_id
    metrics["backend"] = backend
    metrics["protocol_version"] = STREAM_PROTOCOL_VERSION
    return {k: metrics.get(k) for k in CSV_FIELDS}


def run_sweep(configs: list[str], strategies: list[str], max_tokens_values: list[int],
              chunk_size_values: list[int], repetitions: int, port: int,
              output_dir: str, log_dir: str, summary_dir: str | None = None,
              warmup_transactions: int = 1, shuffle_seed: int | None = None,
              checkpoint_intervals: list[int | None] | None = None,
              merge_final_values: list[bool] | None = None,
              schedules: list[Schedule] | None = None,
              network_profile: str = "localhost",
              prompt: str = DEFAULT_PROMPT) -> list[dict]:
    """checkpoint_intervals applies to hash_chain only: each value k adds a
    hash_chain variant that also signs the running chain hash every k chunks
    (None = terminal signature only, the plain hash-chain strategy). k=1
    signs every chunk; k=None/infinity signs once -- the two endpoints of the
    bytes-vs-exposure trade-off this sweeps.

    merge_final_values: run each signed schedule with the terminal record
    separate (False) and/or folded into the last chunk (True).
    schedules: an explicit list of (strategy, k, merge_final), replacing the
    strategies x checkpoint_intervals x merge_final_values product.
    network_profile: put bench.netem_proxy between client and server."""
    checkpoint_intervals = checkpoint_intervals or [None]
    merge_final_values = merge_final_values or [False]
    netem = NETWORK_PROFILES[network_profile]
    os.makedirs(output_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)
    # Same directory/filename convention as bench.orchestrator.run_full_sweep
    # (results/sweep_summaries/{run_id}.json) -- since both sweeps share the
    # same run_id generator, one file per run_id is never ambiguous, and
    # webapp.data_loader.load_sweep_summaries() reads it with zero changes.
    summary_dir = summary_dir or os.path.join(REPO_ROOT, "results", "sweep_summaries")
    os.makedirs(summary_dir, exist_ok=True)
    server_url = f"http://127.0.0.1:{port}"
    base_url = f"http://127.0.0.1:{port + 1000}" if netem else server_url
    all_rows = []
    all_cell_summaries = []
    # One run_id per sweep invocation, embedded in both the output filename and
    # every row's run_id column -- mirrors bench/orchestrator.py's run_full_sweep,
    # so results/streaming/ accumulates every sweep ever run (like results/raw/)
    # instead of each new sweep silently overwriting a fixed "{config}-streaming.csv"
    # and discarding any strategy/response-length combo not re-included this time.
    run_id = new_run_id()
    backend = _current_backend()
    print(f"run_id={run_id} backend={backend} network_profile={network_profile}", flush=True)
    if schedules is None:
        schedules = [(st, k, mf) for st in strategies
                     for k in (checkpoint_intervals if st == "hash_chain" else [None])
                     for mf in (merge_final_values if st != "buffer_and_sign" else [False])]

    for config_key in configs:
        log_path = os.path.join(log_dir, f"streaming-server-{config_key}.log")
        print(f"\n=== Starting server: {config_key} ({SERVER_MODULES[config_key]}) ===", flush=True)
        proc = _start_server(config_key, port, log_path)
        proxy = None
        try:
            _wait_healthy(server_url)
            print(f"Server healthy (pid={proc.pid}).", flush=True)
            if netem:
                proxy = subprocess.Popen(
                    [PYTHON_BIN, "-m", "bench.netem_proxy", "--listen-port", str(port + 1000),
                     "--upstream-port", str(port), "--rtt-ms", str(netem["rtt_ms"]),
                     "--bandwidth-mbps", str(netem["bandwidth_mbps"])],
                    cwd=REPO_ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                _wait_healthy(base_url)

            # Discarded warm-up generation(s). Without this, whichever cell runs
            # first after a server start absorbs the real backend's cold start
            # (model pages faulting in, Metal/CUDA kernel compilation): in the
            # 20260908T180055 Llama sweep, classical/buffer_and_sign -- always
            # first -- showed ~13 s TTFT vs ~1.2 s for the identical generation
            # under hybrid/full_pqc, an ordering artifact, not a crypto cost.
            for _ in range(warmup_transactions):
                w = asyncio.run(_run_one(base_url, config_key, schedules[0][0], min(max_tokens_values),
                                         chunk_size_values[0], 0, run_id, prompt=prompt))
                if w["error"] or not w["stream_fully_verified"]:
                    # e.g. the model file is missing: every request would fail
                    # instantly and the "sweep" would finish in seconds.
                    raise RuntimeError(f"warm-up transaction failed for {config_key}: {w['error']} "
                                       f"(server log: {log_path})")
            if warmup_transactions:
                print(f"  ({warmup_transactions} warm-up transaction(s) discarded)", flush=True)

            rows = []
            combos = [
                (strategy, max_tokens, chunk_size, k, mf)
                for (strategy, k, mf), max_tokens, chunk_size in itertools.product(schedules, max_tokens_values,
                                                                                   chunk_size_values)
            ]
            if shuffle_seed is not None:
                # Fixed-seed shuffle so no strategy is systematically measured
                # first (or last) within a server's lifetime, reproducibly.
                random.Random(f"{shuffle_seed}-{config_key}").shuffle(combos)
            for strategy, max_tokens, chunk_size, k, mf in combos:
                for rep in range(1, repetitions + 1):
                    # One ResourceSampler per transaction -- the finest-grained
                    # loop here, mirroring bench.orchestrator's one-sampler-per-
                    # (config, concurrency, repetition) cell. A single streaming
                    # transaction can easily finish faster than one 0.25s sample
                    # interval (short response, high synthetic token rate), in
                    # which case summary() honestly reports "no samples" rather
                    # than fabricating a number -- same as the concurrency sweep
                    # already does for short cells.
                    sampler = ResourceSampler(pid=proc.pid, interval_s=0.25)
                    sampler.start()
                    row = asyncio.run(
                        _run_one(base_url, config_key, strategy, max_tokens, chunk_size, rep, run_id, backend,
                                 checkpoint_interval=k, merge_final=mf, prompt=prompt,
                                 network_profile=network_profile)
                    )
                    resource_summary = sampler.summary()
                    rows.append(row)
                    all_cell_summaries.append({
                        "run_id": run_id,
                        "run_type": "streaming",
                        "backend": backend,
                        "config": config_key,
                        "strategy": strategy,
                        "max_tokens": max_tokens,
                        "chunk_size_tokens": chunk_size,
                        "checkpoint_interval": k,
                        "merge_final": mf,
                        "network_profile": network_profile,
                        "repetition": rep,
                        "n_errors": 1 if row["error"] else 0,
                        **resource_summary,
                    })
                    if row["error"]:
                        print(f"  {config_key:<10} {strategy:<16} tokens={max_tokens:<5} "
                              f"chunk={chunk_size:<4} rep={rep} -> ERROR: {row['error']}", flush=True)
                    else:
                        print(f"  {config_key:<10} {strategy:<16} tokens={max_tokens:<5} "
                              f"chunk={chunk_size:<4} k={k} merge={int(mf)} rep={rep} -> "
                              f"ttft={row['ttft_ms']:.1f}ms ttfvt={row['ttfvt_ms'] or 0:.1f}ms "
                              f"sig_bytes={row['total_signature_bytes']:<7} sse_bytes={row['sse_bytes']:<7} "
                              f"exposure={row['exposure_display_chunks']} chunks "
                              f"verified={row['stream_fully_verified']}",
                              flush=True)

            net_tag = "" if network_profile == "localhost" else f"-net_{network_profile}"
            out_path = os.path.join(output_dir, f"{config_key}-streaming{net_tag}-{run_id}.csv")
            n_bad = sum(1 for r in rows if r["error"] or not r["stream_fully_verified"])
            with open(out_path, "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
                writer.writeheader()
                writer.writerows(rows)
            print(f"Wrote {len(rows)} rows to {out_path}", flush=True)
            if rows and n_bad > 0.05 * len(rows):
                raise RuntimeError(f"{n_bad}/{len(rows)} streams failed or did not verify for {config_key}")
            all_rows.extend(rows)
        finally:
            print(f"Stopping server: {config_key}", flush=True)
            if proxy is not None:
                proxy.terminate()
                proxy.wait(timeout=10)
            _stop_server(proc)
            time.sleep(1.0)

    if all_cell_summaries:
        summary_path = os.path.join(summary_dir, f"{run_id}.json")
        with open(summary_path, "w") as f:
            json.dump(all_cell_summaries, f, indent=2)
        print(f"\nWrote per-transaction summary (incl. resource usage) to {summary_path}", flush=True)

    return all_rows


def main():
    parser = argparse.ArgumentParser(description="PQ-Shield streaming signature-overhead sweep")
    parser.add_argument("--configs", default="classical,classical-ecdhe,hybrid,hybrid-kex,full-pqc")
    parser.add_argument("--strategies", default="buffer_and_sign,per_chunk,hash_chain")
    parser.add_argument("--max-tokens", default="50,200,500", help="Comma-separated response lengths")
    parser.add_argument("--chunk-size-tokens", default="1,5,20", help="Comma-separated chunk granularities")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--warmup-transactions", type=int, default=1,
                         help="Discarded generations after each server start (absorbs backend cold start)")
    parser.add_argument("--shuffle-seed", type=int, default=None,
                         help="Shuffle the (strategy, length, chunk) order per config with this seed")
    parser.add_argument("--checkpoint-intervals", default="0",
                         help="hash_chain checkpoint intervals in chunks, comma-separated; 0 = none "
                              "(terminal signature only). E.g. 0,1,2,5,10,20")
    parser.add_argument("--merge-final", default="0",
                         help="Comma-separated 0/1: terminal record separate (0) and/or folded into the last chunk (1)")
    parser.add_argument("--network-profile", default="localhost", choices=list(NETWORK_PROFILES))
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--output-dir", default=os.path.join(REPO_ROOT, "results", "streaming"))
    parser.add_argument("--log-dir", default=os.path.join(REPO_ROOT, "results", "server_logs"))
    parser.add_argument("--summary-dir", default=None,
                         help="Where to write the per-transaction CPU%%/RSS summary JSON; "
                              "default results/sweep_summaries (same directory bench.orchestrator uses).")
    args = parser.parse_args()

    configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    strategies = [s.strip() for s in args.strategies.split(",") if s.strip()]
    max_tokens_values = [int(x) for x in args.max_tokens.split(",") if x.strip()]
    chunk_size_values = [int(x) for x in args.chunk_size_tokens.split(",") if x.strip()]
    checkpoint_intervals = [int(x) or None for x in args.checkpoint_intervals.split(",") if x.strip()]

    run_sweep(configs, strategies, max_tokens_values, chunk_size_values,
              args.repetitions, args.port, args.output_dir, args.log_dir,
              summary_dir=args.summary_dir,
              warmup_transactions=args.warmup_transactions, shuffle_seed=args.shuffle_seed,
              checkpoint_intervals=checkpoint_intervals,
              merge_final_values=[bool(int(x)) for x in args.merge_final.split(",") if x.strip()],
              network_profile=args.network_profile)


if __name__ == "__main__":
    main()

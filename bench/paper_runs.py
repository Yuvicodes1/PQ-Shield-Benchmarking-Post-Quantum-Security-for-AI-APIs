"""Runs every experiment the journal paper reports, in one sequential pass on
one host, and records each sweep's run_id in results/paper_runs.json so
`python -m analysis.paper_figures` picks them up with no flags.

Order (each step is independent; a failing step is logged and skipped, and
the manifest is rewritten after every step so a partial run is still usable):

  1. primitive micro-benchmark            validation.primitive_bench
  2. concurrency matrix                   5 configs x {10,100,1000} x 5 reps
  3. payload-shape sweep                  4 profiles x 5 configs x c=10 x 5 reps
  4. network-emulation sweep              4 paths x 5 configs x c=10 x 5 reps
  5. single-transaction HNDL + MITM       4 protected configs
  6. streaming strategies (real Llama)    4 configs x 3 strategies x {50,200} tok x 10 reps
  7. streaming HNDL (real Llama)          4 configs x {50,200,500,2000} tok
  8. streaming sequence attacks (Llama)   4 configs x 3 strategies x {drop,reorder} x 10 trials
  9. checkpoint frontier (Llama)          hash-chain, k in {1,2,5,10,20,inf}, Hybrid + Full PQC x 5 reps
 10. checkpoint sequence attacks (Llama)  same k values, drop/reorder x 5 trials
 11. handshake amortization              6 configs x {1,10,100} requests per key exchange x 5 reps
 12. concurrency supplement              Control (re-run after endpoint fix) + Hybrid-KEX, same settings as step 2
 13. matched-protocol control            Control-2RT (two no-crypto requests), same settings as step 2

Second review round (each supersedes the step noted, or adds a new result):
 14. signing-cost diagnostic (Llama)      sign/verify idle vs spaced vs under generation (validation.contention_check)
 15. concurrency: Hybrid-KEX-PQ           X25519MLKEM768 + ML-DSA-65, same settings as step 2
 16. streaming strategies, CPU time       step 6 with 6 configs, recording thread-CPU time per signature
 17. checkpoint frontier, CPU time        step 9 with Hybrid, Full PQC, Hybrid-KEX-PQ
 18. stream attack campaign (Llama)       static + adaptive attacks, 500 trials/cell, false-rejection baseline
                                          (supersedes steps 8 and 10)
 19. key substitution (full MITM)         unauthenticated vs pinned-identity handshake, 300 trials/cell
 20. authenticated-handshake cost         c=10, each protected config with and without handshake auth, interleaved
 21. single-transaction + streaming HNDL  for Hybrid-KEX-PQ (steps 5 and 7 for the added config)

Third review round (client now records both release policies, time to first
verified token, and wire bytes; samplers no longer accumulate):
 22. streaming strategies v3 (Llama)      6 configs x {buffer, per-chunk, hash-chain, aead_seq} x {50,200} x 10 reps
 23. checkpoint frontier v3 (Llama)       3 configs, k in {1,2,5,10,20,inf} x terminal separate/merged, + per-chunk
                                          merged, aead_seq, 5 reps
 24. streaming over emulated links        3 configs x 5 schedules x 4 paths x 5 reps (Llama), and the same on the
                                          mobile/WAN paths with a 150 tok/s synthetic generator (hosted-model speed)
 25. chunk-size / length sensitivity      2 configs x 3 schedules x chunk {1,5,10,20} x {50,200,500} tok x 3 reps
 26. stream attack campaign v3 (Llama)    step 18 plus merged-terminal and aead_seq cells -> campaign_v3.json
 27. concurrency, all 8 in one run        step 2 with every configuration in one run (supersedes 2, 12, 13, 15)
 28. payload, network, session reuse      steps 3, 4, 11 with Hybrid-KEX-PQ added (all 8 configs in one run)
 29. concurrency, two hosts               step 27 with the servers on a second machine (--remote-agent)

Nothing else should run on the machine meanwhile -- every step measures time.
Existing threat/validation result files are copied to
results/archive/pre_rerun_<timestamp>/ before being overwritten.

Usage:
    python -m bench.paper_runs                 # everything (~3 h)
    python -m bench.paper_runs --steps 6,7,8   # a subset
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import traceback

from bench.orchestrator import PYTHON_BIN, REPO_ROOT, _start_server, _stop_server, _wait_healthy, run_full_sweep

RESULTS = os.path.join(REPO_ROOT, "results")
MANIFEST = os.path.join(RESULTS, "paper_runs.json")
ALL_CONFIGS = ["control", "control-2rt", "classical", "classical-ecdhe", "hybrid", "hybrid-kex", "full-pqc"]
PROTECTED = ["classical", "classical-ecdhe", "hybrid", "hybrid-kex", "full-pqc"]
# Added in the second review round; steps 15-21 include it, steps 1-13 predate it.
PROTECTED_V2 = PROTECTED + ["hybrid-kex-pq"]
CRYPTO = {"classical": "classical", "classical-ecdhe": "classical_ecdhe", "hybrid": "hybrid",
          "hybrid-kex": "hybrid_kex", "full-pqc": "full_pqc", "hybrid-kex-pq": "hybrid_kex_pq"}
ALL_CONFIGS_V3 = ALL_CONFIGS + ["hybrid-kex-pq"]
CHECKPOINT_KS = [None, 1, 2, 5, 10, 20]
# A prompt that reliably runs to 500 tokens (step 25), so length is controlled by max_tokens, not by EOS.
LONG_PROMPT = (
    "Write a detailed technical report, with numbered sections and several paragraphs each, on migrating "
    "a production machine-learning inference API to post-quantum cryptography: threat model, key exchange, "
    "signatures, streaming responses, performance testing, rollout, monitoring, and incident response."
)
REMOTE_AGENT: str | None = None  # set from --remote-agent
PROFILES = ["tabular_small", "image_cnn", "embedding", "llm_completion"]
NETWORKS = ["localhost", "metro", "wan", "mobile"]
PORT = 8000


def _log(msg: str) -> None:
    print(f"\n[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _load_manifest() -> dict:
    if os.path.isfile(MANIFEST):
        with open(MANIFEST) as f:
            return json.load(f)
    return {}


def _save_manifest(m: dict) -> None:
    with open(MANIFEST, "w") as f:
        json.dump(m, f, indent=2)


def _run(cmd: list[str], env: dict | None = None) -> None:
    full_env = {**os.environ, **(env or {})}
    subprocess.run(cmd, cwd=REPO_ROOT, env=full_env, check=True)


def _archive() -> str:
    dest = os.path.join(RESULTS, "archive", f"pre_rerun_{time.strftime('%Y%m%dT%H%M%S')}")
    for sub in ["hndl", "mitm", os.path.join("streaming", "mitm"), "validation"]:
        src = os.path.join(RESULTS, sub)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(dest, sub), dirs_exist_ok=True)
    return dest


def _sweep(**kw) -> str:
    cells = run_full_sweep(port=PORT, raw_dir=os.path.join(RESULTS, "raw"),
                           log_dir=os.path.join(RESULTS, "server_logs"), **kw)
    return cells[0]["run_id"]


# --------------------------------------------------------------------------- steps

def step_primitives(m: dict) -> None:
    _run([PYTHON_BIN, "-m", "validation.primitive_bench", "--iterations", "2000",
          "--output", os.path.join(RESULTS, "validation", "primitive_bench.json")])
    m["primitives"] = "results/validation/primitive_bench.json"


def step_concurrency(m: dict) -> None:
    m["concurrency"] = _sweep(configs=ALL_CONFIGS, concurrency_levels=[10, 100, 1000], repetitions=5,
                              requests_per_concurrency=10, min_requests=50)


def step_payload(m: dict) -> None:
    m["payload"] = []
    for prof in PROFILES:
        m["payload"].append(_sweep(configs=ALL_CONFIGS, concurrency_levels=[10], repetitions=5,
                                   requests_per_concurrency=10, min_requests=100, payload_profile=prof))
        _save_manifest(m)


def step_network(m: dict) -> None:
    m["network"] = []
    for net in NETWORKS:
        m["network"].append(_sweep(configs=ALL_CONFIGS, concurrency_levels=[10], repetitions=5,
                                   requests_per_concurrency=10, min_requests=100, network_profile=net))
        _save_manifest(m)


def step_threats(m: dict, configs: list[str] | None = None) -> None:
    os.makedirs(os.path.join(RESULTS, "hndl"), exist_ok=True)
    os.makedirs(os.path.join(RESULTS, "mitm"), exist_ok=True)
    for cfg in configs or PROTECTED:
        crypto = CRYPTO[cfg]
        proc = _start_server(cfg, PORT, os.path.join(RESULTS, "server_logs", f"threat-server-{cfg}.log"))
        try:
            _wait_healthy(f"http://127.0.0.1:{PORT}")
            _log(f"HNDL capture: {cfg}")
            _run([PYTHON_BIN, "-m", "threats.hndl_capture", "--configuration", cfg,
                  "--url", f"http://127.0.0.1:{PORT}", "--requests", "1000",
                  "--output", os.path.join(RESULTS, "hndl", f"{crypto}-hndl.csv")])
            for target in ["ciphertext", "signature"]:
                _log(f"MITM {target} tampering: {cfg}")
                proxy = subprocess.Popen(
                    [PYTHON_BIN, "-m", "threats.mitm_harness", "--upstream", f"http://127.0.0.1:{PORT}",
                     "--listen-port", str(PORT + 1000), "--tamper-target", target],
                    cwd=REPO_ROOT, start_new_session=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(1.5)
                    _run([PYTHON_BIN, "-m", "threats.mitm_experiment", "--configuration", cfg,
                          "--proxy-url", f"http://127.0.0.1:{PORT + 1000}", "--requests", "100",
                          "--tamper-target", target,
                          "--output", os.path.join(RESULTS, "mitm", f"{crypto}-mitm-{target}.csv")])
                finally:
                    _stop_server(proxy)
                    time.sleep(0.5)
        finally:
            _stop_server(proc)
            time.sleep(1.0)
    m["threats"] = "results/hndl/*-hndl-summary.json, results/mitm/*-summary.json"


def _llama_env() -> dict:
    return {"PQ_SHIELD_STREAMING_BACKEND": "llama_cpp"}


def step_streaming(m: dict) -> None:
    os.environ.update(_llama_env())  # streaming_runner reads it per sweep; servers inherit it
    from bench.streaming_runner import run_sweep
    rows = run_sweep(configs=PROTECTED, strategies=["buffer_and_sign", "per_chunk", "hash_chain"],
                     max_tokens_values=[50, 200], chunk_size_values=[5], repetitions=10, port=PORT,
                     output_dir=os.path.join(RESULTS, "streaming"),
                     log_dir=os.path.join(RESULTS, "server_logs"),
                     warmup_transactions=1, shuffle_seed=1)
    m["streaming"] = rows[0]["run_id"]
    m["streaming_backend"] = "llama_cpp"


def step_streaming_hndl(m: dict, configs: list[str] | None = None) -> None:
    _run([PYTHON_BIN, "-m", "threats.streaming_hndl_experiment", "--configs", ",".join(configs or PROTECTED),
          "--port", str(PORT), "--max-tokens", "50,200,500,2000"], env=_llama_env())
    m["streaming_hndl"] = "results/hndl/streaming/ (llama_cpp)"


def step_streaming_mitm(m: dict) -> None:
    _run([PYTHON_BIN, "-m", "threats.streaming_mitm_experiment", "--configs", ",".join(PROTECTED),
          "--port", str(PORT), "--trials", "10"], env=_llama_env())
    m["streaming_mitm"] = "results/streaming/mitm/ (llama_cpp)"


def step_checkpoint(m: dict) -> None:
    os.environ.update(_llama_env())
    from bench.streaming_runner import run_sweep
    rows = run_sweep(configs=["hybrid", "full-pqc"], strategies=["hash_chain"], max_tokens_values=[200],
                     chunk_size_values=[5], repetitions=5, port=PORT,
                     output_dir=os.path.join(RESULTS, "streaming"), log_dir=os.path.join(RESULTS, "server_logs"),
                     warmup_transactions=1, shuffle_seed=2, checkpoint_intervals=CHECKPOINT_KS)
    m["checkpoint"] = rows[0]["run_id"]


def step_checkpoint_attacks(m: dict) -> None:
    _run([PYTHON_BIN, "-m", "threats.streaming_mitm_experiment", "--configs", "hybrid,full-pqc",
          "--strategies", "hash_chain", "--attacks", "drop,reorder,replay", "--trials", "5", "--max-tokens", "200",
          "--checkpoint-intervals", ",".join(str(k) for k in CHECKPOINT_KS if k), "--port", str(PORT)],
         env=_llama_env())
    m["checkpoint_attacks"] = "results/streaming/mitm/checkpoints/ (llama_cpp)"


def step_amortization(m: dict) -> None:
    m["amortization"] = []
    for n in [1, 10, 100]:
        # 1,000 requests over 10 workers = ~100 per worker, so a 100-request session completes.
        m["amortization"].append(_sweep(configs=ALL_CONFIGS, concurrency_levels=[10], repetitions=5,
                                        requests_per_concurrency=100, min_requests=1000,
                                        requests_per_handshake=n))
        _save_manifest(m)


def step_control_2rt(m: dict) -> None:
    """Control-2RT makes the same two HTTP requests as a protected transaction
    (no-crypto GET /handshake, then POST /predict), so protected minus
    Control-2RT isolates cryptographic overhead from protocol overhead."""
    m["concurrency_control_2rt"] = _sweep(configs=["control-2rt"], concurrency_levels=[10, 100, 1000],
                                          repetitions=5, requests_per_concurrency=10, min_requests=50)


def capture_environment(filename: str = "environment.json") -> dict:
    """Versions and hashes needed to reproduce the run, written to
    paper/<filename> (committed with the paper)."""
    import hashlib
    import importlib.metadata as md
    import platform

    def ver(pkg: str) -> str | None:
        try:
            return md.version(pkg)
        except md.PackageNotFoundError:
            return None

    def sh(cmd: list[str]) -> str | None:
        try:
            return subprocess.run(cmd, capture_output=True, text=True, cwd=REPO_ROOT, timeout=20).stdout.strip() or None
        except Exception:
            return None

    def sha256(path: str | None) -> str | None:
        if not path or not os.path.isfile(path):
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()

    try:
        from cryptography.hazmat.backends.openssl.backend import backend as ossl
        openssl = ossl.openssl_version_text()
    except Exception:
        openssl = None
    model_path = os.environ.get("PQ_SHIELD_LLAMA_MODEL_PATH")
    env = {
        "captured": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "os": f"{platform.system()} {platform.mac_ver()[0] or platform.release()}",
        "machine": platform.machine(),
        "cpu": sh(["sysctl", "-n", "machdep.cpu.brand_string"]),
        "cpu_count": os.cpu_count(),
        "memory_gb": round(int(sh(["sysctl", "-n", "hw.memsize"]) or 0) / 2**30, 1),
        "python": platform.python_version(),
        "packages": {p: ver(p) for p in ["fastapi", "uvicorn", "httpx", "cryptography", "numpy", "scipy", "pandas",
                                         "scikit-learn", "matplotlib", "llama_cpp_python", "psutil"]},
        "openssl": openssl,
        "liboqs_commit": sh(["git", "-C", "liboqs", "rev-parse", "HEAD"]),
        "repo_commit": sh(["git", "rev-parse", "HEAD"]),
        "repo_dirty": bool(sh(["git", "status", "--porcelain", "--untracked-files=no"])),
        "llama_model_file": os.path.basename(model_path) if model_path else None,
        "llama_model_sha256": sha256(model_path),
        "classifier_model_sha256": sha256(os.path.join(REPO_ROOT, "model", "artifacts", "model.pkl")),
        "power": sh(["pmset", "-g", "batt"]),
        # Listen-queue limit: at 1,000 connections macOS 27 refuses connections
        # once the queue (default 128) overflows, where 26.6 dropped the SYN
        # and the client retried; the round-3 concurrency run raises it to 1024.
        "somaxconn": sh(["sysctl", "-n", "kern.ipc.somaxconn"]),
    }
    out = os.path.join(REPO_ROOT, "paper", filename)
    with open(out, "w") as f:
        json.dump(env, f, indent=2)
    return env


def step_concurrency_supplement(m: dict) -> None:
    """Control (re-run after its endpoint was fixed to run in the thread pool,
    like the protected ones) and Hybrid-KEX (added after the main sweep),
    with the main sweep's exact settings. analysis.paper_figures keeps each
    config's latest run, so these supersede the main sweep's Control rows."""
    m["concurrency_supplement"] = _sweep(configs=["control", "hybrid-kex"], concurrency_levels=[10, 100, 1000],
                                         repetitions=5, requests_per_concurrency=10, min_requests=50)


def step_signing_diagnostic(m: dict) -> None:
    _run([PYTHON_BIN, "-m", "validation.contention_check", "--n", "300", "--n-spaced", "100",
          "--out", os.path.join(RESULTS, "validation", "contention_check.csv")], env=_llama_env())
    m["signing_diagnostic"] = "results/validation/contention_check.csv"


def step_concurrency_hkpq(m: dict) -> None:
    m["concurrency_hybrid_kex_pq"] = _sweep(configs=["hybrid-kex-pq"], concurrency_levels=[10, 100, 1000],
                                            repetitions=5, requests_per_concurrency=10, min_requests=50)


def step_streaming_v2(m: dict) -> None:
    os.environ.update(_llama_env())
    from bench.streaming_runner import run_sweep
    rows = run_sweep(configs=PROTECTED_V2, strategies=["buffer_and_sign", "per_chunk", "hash_chain"],
                     max_tokens_values=[50, 200], chunk_size_values=[5], repetitions=10, port=PORT,
                     output_dir=os.path.join(RESULTS, "streaming"),
                     log_dir=os.path.join(RESULTS, "server_logs"),
                     warmup_transactions=1, shuffle_seed=3)
    m["streaming"] = rows[0]["run_id"]
    m["streaming_backend"] = "llama_cpp"


def step_checkpoint_v2(m: dict) -> None:
    os.environ.update(_llama_env())
    from bench.streaming_runner import run_sweep
    rows = run_sweep(configs=["hybrid", "full-pqc", "hybrid-kex-pq"], strategies=["hash_chain"],
                     max_tokens_values=[200], chunk_size_values=[5], repetitions=5, port=PORT,
                     output_dir=os.path.join(RESULTS, "streaming"), log_dir=os.path.join(RESULTS, "server_logs"),
                     warmup_transactions=1, shuffle_seed=4, checkpoint_intervals=CHECKPOINT_KS)
    m["checkpoint"] = rows[0]["run_id"]


def step_attack_campaign(m: dict) -> None:
    _run([PYTHON_BIN, "-m", "threats.streaming_attack_campaign", "--configs", ",".join(PROTECTED_V2),
          "--trials", "500", "--pool", "10", "--max-tokens", "100", "--port", str(PORT),
          "--output", os.path.join(RESULTS, "streaming", "mitm", "campaign.json")], env=_llama_env())
    m["attack_campaign"] = "results/streaming/mitm/campaign.json"


def step_key_substitution(m: dict) -> None:
    _run([PYTHON_BIN, "-m", "threats.key_substitution", "--configs", ",".join(PROTECTED_V2),
          "--trials", "300", "--port", str(PORT),
          "--output", os.path.join(RESULTS, "mitm", "key_substitution.json")])
    m["key_substitution"] = "results/mitm/key_substitution.json"


def step_auth_cost(m: dict) -> None:
    """Each config with and without handshake authentication, back to back,
    so the pair shares thermal state; the order within a pair alternates."""
    m["auth_cost"] = []
    for i, cfg in enumerate(PROTECTED_V2):
        for auth in ([False, True] if i % 2 == 0 else [True, False]):
            run_id = _sweep(configs=[cfg], concurrency_levels=[10], repetitions=5,
                            requests_per_concurrency=10, min_requests=100, auth_handshake=auth)
            m["auth_cost"].append({"config": cfg, "auth": auth, "run_id": run_id})
            _save_manifest(m)


def _stream_sweep(**kw) -> str:
    from bench.streaming_runner import run_sweep
    kw.setdefault("output_dir", os.path.join(RESULTS, "streaming"))
    kw.setdefault("log_dir", os.path.join(RESULTS, "server_logs"))
    kw.setdefault("warmup_transactions", 1)
    kw.setdefault("chunk_size_values", [5])
    rows = run_sweep(port=PORT, **kw)
    return rows[0]["run_id"]


def step_streaming_v3(m: dict) -> None:
    os.environ.update(_llama_env())
    m["streaming_v3"] = _stream_sweep(configs=PROTECTED_V2,
                                      strategies=["buffer_and_sign", "per_chunk", "hash_chain", "aead_seq"],
                                      max_tokens_values=[50, 200], repetitions=10, shuffle_seed=5)


def step_checkpoint_v3(m: dict) -> None:
    os.environ.update(_llama_env())
    schedules = ([("hash_chain", k, mf) for k in CHECKPOINT_KS for mf in (False, True)]
                 + [("per_chunk", None, False), ("per_chunk", None, True), ("aead_seq", None, False)])
    m["checkpoint_v3"] = _stream_sweep(configs=["hybrid", "full-pqc", "hybrid-kex-pq"], strategies=[],
                                       schedules=schedules, max_tokens_values=[200], repetitions=5,
                                       shuffle_seed=6)


STREAM_NET_SCHEDULES = [("buffer_and_sign", None, False), ("per_chunk", None, False), ("hash_chain", 5, False),
                        ("hash_chain", None, False), ("aead_seq", None, False)]


def step_streaming_network(m: dict) -> None:
    m["streaming_network"] = []
    os.environ.update(_llama_env())
    for net in NETWORKS:
        m["streaming_network"].append({"backend": "llama_cpp", "network": net, "run_id": _stream_sweep(
            configs=["hybrid", "full-pqc", "hybrid-kex-pq"], strategies=[], schedules=STREAM_NET_SCHEDULES,
            max_tokens_values=[200], repetitions=5, shuffle_seed=7, network_profile=net)})
        _save_manifest(m)
    # A fast generator, as from a hosted model: signature bytes compete with
    # tokens for the link instead of hiding behind slow generation.
    saved = {k: os.environ.get(k) for k in ("PQ_SHIELD_STREAMING_BACKEND", "PQ_SHIELD_SYNTHETIC_TOKENS_PER_SEC")}
    os.environ.update({"PQ_SHIELD_STREAMING_BACKEND": "synthetic", "PQ_SHIELD_SYNTHETIC_TOKENS_PER_SEC": "150"})
    try:
        for net in ["localhost", "wan", "mobile"]:
            m["streaming_network"].append({"backend": "synthetic-150tps", "network": net, "run_id": _stream_sweep(
                configs=["hybrid", "full-pqc", "hybrid-kex-pq"], strategies=[], schedules=STREAM_NET_SCHEDULES,
                max_tokens_values=[200], repetitions=5, shuffle_seed=8, network_profile=net)})
            _save_manifest(m)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def step_chunk_sensitivity(m: dict) -> None:
    os.environ.update(_llama_env())
    m["chunk_sensitivity"] = _stream_sweep(
        configs=["hybrid", "full-pqc"], strategies=[],
        schedules=[("per_chunk", None, False), ("hash_chain", 5, False), ("hash_chain", None, False)],
        max_tokens_values=[50, 200, 500], chunk_size_values=[1, 5, 10, 20], repetitions=3, shuffle_seed=9,
        prompt=LONG_PROMPT)


def step_attack_campaign_v3(m: dict) -> None:
    _run([PYTHON_BIN, "-m", "threats.streaming_attack_campaign", "--configs", ",".join(PROTECTED_V2),
          "--trials", "500", "--pool", "10", "--max-tokens", "100", "--port", str(PORT),
          "--output", os.path.join(RESULTS, "streaming", "mitm", "campaign_v3.json")], env=_llama_env())
    m["attack_campaign_v3"] = "results/streaming/mitm/campaign_v3.json"


def step_concurrency_v3(m: dict) -> None:
    m["concurrency_v3"] = _sweep(configs=ALL_CONFIGS_V3, concurrency_levels=[10, 100, 1000], repetitions=5,
                                 requests_per_concurrency=10, min_requests=50)


def step_secondary_sweeps_v3(m: dict) -> None:
    m["payload_v3"], m["network_v3"], m["amortization_v3"] = [], [], []
    for prof in PROFILES:
        m["payload_v3"].append(_sweep(configs=ALL_CONFIGS_V3, concurrency_levels=[10], repetitions=5,
                                      requests_per_concurrency=10, min_requests=100, payload_profile=prof))
        _save_manifest(m)
    for net in NETWORKS:
        m["network_v3"].append(_sweep(configs=ALL_CONFIGS_V3, concurrency_levels=[10], repetitions=5,
                                      requests_per_concurrency=10, min_requests=100, network_profile=net))
        _save_manifest(m)
    for n in [1, 10, 100]:
        m["amortization_v3"].append(_sweep(configs=ALL_CONFIGS_V3, concurrency_levels=[10], repetitions=5,
                                           requests_per_concurrency=100, min_requests=1000,
                                           requests_per_handshake=n))
        _save_manifest(m)


def step_concurrency_two_host(m: dict) -> None:
    if not REMOTE_AGENT:
        raise RuntimeError("step 29 needs --remote-agent http://<server-host>:7999 (see bench/server_agent.py)")
    m["concurrency_two_host"] = _sweep(configs=ALL_CONFIGS_V3, concurrency_levels=[10, 100, 1000],
                                       repetitions=5, requests_per_concurrency=10, min_requests=50,
                                       remote_agent=REMOTE_AGENT)


def step_hndl_hkpq(m: dict) -> None:
    step_threats(m, configs=["hybrid-kex-pq"])
    step_streaming_hndl(m, configs=["hybrid-kex-pq"])


STEPS = {
    1: ("primitive micro-benchmark", step_primitives),
    2: ("concurrency matrix", step_concurrency),
    3: ("payload-shape sweep", step_payload),
    4: ("network-emulation sweep", step_network),
    5: ("single-transaction HNDL + MITM", step_threats),
    6: ("streaming strategies (Llama)", step_streaming),
    7: ("streaming HNDL (Llama)", step_streaming_hndl),
    8: ("streaming sequence attacks (Llama)", step_streaming_mitm),
    9: ("checkpoint frontier (Llama)", step_checkpoint),
    10: ("checkpoint sequence attacks (Llama)", step_checkpoint_attacks),
    11: ("handshake amortization", step_amortization),
    12: ("concurrency supplement: Control re-run + Hybrid-KEX", step_concurrency_supplement),
    13: ("matched-protocol control (Control-2RT)", step_control_2rt),
    14: ("signing-cost diagnostic (Llama)", step_signing_diagnostic),
    15: ("concurrency: Hybrid-KEX-PQ", step_concurrency_hkpq),
    16: ("streaming strategies with CPU time (Llama)", step_streaming_v2),
    17: ("checkpoint frontier with CPU time (Llama)", step_checkpoint_v2),
    18: ("stream attack campaign (Llama)", step_attack_campaign),
    19: ("key substitution (full MITM)", step_key_substitution),
    20: ("authenticated-handshake cost", step_auth_cost),
    21: ("HNDL for Hybrid-KEX-PQ", step_hndl_hkpq),
    22: ("streaming strategies v3 (Llama)", step_streaming_v3),
    23: ("checkpoint frontier v3 (Llama)", step_checkpoint_v3),
    24: ("streaming over emulated links", step_streaming_network),
    25: ("chunk-size / length sensitivity (Llama)", step_chunk_sensitivity),
    26: ("stream attack campaign v3 (Llama)", step_attack_campaign_v3),
    27: ("concurrency, all 8 configurations in one run", step_concurrency_v3),
    28: ("payload, network, session reuse with Hybrid-KEX-PQ", step_secondary_sweeps_v3),
    29: ("concurrency, two hosts", step_concurrency_two_host),
}


def main() -> None:
    ap = argparse.ArgumentParser(description="Run every PQ-Shield experiment the paper reports")
    ap.add_argument("--steps", default=",".join(str(k) for k in STEPS), help="Comma-separated step numbers")
    ap.add_argument("--no-figures", action="store_true", help="Skip regenerating paper figures at the end")
    ap.add_argument("--remote-agent", default=None,
                    help="bench.server_agent URL on the server host, for step 29 (token: PQ_SHIELD_AGENT_TOKEN)")
    args = ap.parse_args()
    global REMOTE_AGENT
    REMOTE_AGENT = args.remote_agent
    steps = [int(s) for s in args.steps.split(",") if s.strip()]

    # .env carries PQ_SHIELD_OQS_LIB and the Llama model path; servers inherit os.environ.
    from webapp.bootstrap import load_dotenv_if_needed
    load_dotenv_if_needed()
    os.environ.pop("ANTHROPIC_API_KEY", None)  # not needed by any experiment

    m = _load_manifest()
    m.setdefault("started", time.strftime("%Y-%m-%dT%H:%M:%S"))
    # Third-round steps record their own environment instead of overwriting
    # the one the submitted results were measured in.
    if min(steps) >= 22:
        m["environment_round3"] = capture_environment("environment_round3.json")
    else:
        m["environment"] = capture_environment()
    if any(s in steps for s in (1, 5, 7, 8, 10, 18, 19, 21)):
        m["archive"] = _archive()
        _log(f"Archived existing threat/validation results to {m['archive']}")
    _save_manifest(m)

    failed = []
    for n in steps:
        name, fn = STEPS[n]
        _log(f"=== STEP {n}: {name} ===")
        t0 = time.time()
        try:
            fn(m)
            m.setdefault("completed_steps", [])
            if n not in m["completed_steps"]:
                m["completed_steps"].append(n)
            _log(f"STEP {n} done in {(time.time() - t0) / 60:.1f} min")
        except Exception:
            failed.append(n)
            traceback.print_exc()
            _log(f"STEP {n} FAILED after {(time.time() - t0) / 60:.1f} min -- continuing")
        m["failed_steps"] = failed
        _save_manifest(m)

    m["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    _save_manifest(m)
    _log(f"All done. Failed steps: {failed or 'none'}. Manifest: {MANIFEST}")
    if not args.no_figures:
        # the manuscript's figures and generated tables come from the December (round-3) sweeps when present
        _run([PYTHON_BIN, "-m", "analysis.paper_figures"] + (["--round3"] if "concurrency_v3" in m else []))
        _run([PYTHON_BIN, "-m", "analysis.signature_schemes"])
        if any(s in steps for s in (22, 23, 24, 25, 26)):
            _run([PYTHON_BIN, "-m", "analysis.revision3"])
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

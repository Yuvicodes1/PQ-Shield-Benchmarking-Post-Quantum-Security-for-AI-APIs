"""Orchestrates the full benchmark matrix: for each configuration, starts
the matching uvicorn server fresh, runs bench.runner.run_sweep_cell for
every (concurrency, repetition) pair, then kills the server before moving
to the next configuration -- so no two configurations ever share a process
or contend for the same CPU core at the same time.

Usage:
    python -m bench.orchestrator --configs control,classical,classical-ecdhe,hybrid,hybrid-kex,full-pqc \
        --concurrency 10,100,1000 --repetitions 5 --requests-per-concurrency 10

`--requests-per-concurrency` sets requests = concurrency * this value for
each cell (matching the design doc's `concurrency * 10` convention), with
`--min-requests` as a floor for low-concurrency cells.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import signal
import subprocess
import sys
import time

import httpx

from bench.netem_proxy import NETWORK_PROFILES
from bench.runner import new_run_id, run_sweep_cell, write_csv
from crypto.instrumentation import ResourceSampler

SERVER_MODULES = {
    "control": "api.server:app",
    "control-2rt": "api.server:app",  # same server; the client makes the extra no-crypto round trip
    "classical": "api.server_config_a:app",
    "classical-ecdhe": "api.server_config_ecdhe:app",
    "hybrid": "api.server_config_b:app",
    "hybrid-kex": "api.server_config_hybridkex:app",
    "hybrid-kex-pq": "api.server_config_hybridkexpq:app",
    "full-pqc": "api.server_config_c:app",
}

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYTHON_BIN = os.path.join(REPO_ROOT, ".venv", "bin", "python")
if not os.path.isfile(PYTHON_BIN):
    PYTHON_BIN = sys.executable

# Recorded into every sweep-summary cell: results from different hosts (the
# single-core sandbox vs. the M3 laptop) are not comparable in absolute terms,
# so each cell has to say which machine produced it.
HOST_INFO = {
    "host_system": platform.system(),
    "host_machine": platform.machine(),
    "host_cpu_count": os.cpu_count(),
    "host_python": platform.python_version(),
}


def _start_server(config_key: str, port: int, log_path: str, extra_env: dict | None = None) -> subprocess.Popen:
    module = SERVER_MODULES[config_key]
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    log_f = open(log_path, "w")
    proc = subprocess.Popen(
        [PYTHON_BIN, "-m", "uvicorn", module, "--port", str(port), "--log-level", "warning"],
        env=env,
        stdout=log_f,
        stderr=subprocess.STDOUT,
        cwd=REPO_ROOT,
        start_new_session=True,  # own process group, so we can kill children too
    )
    return proc


class RemoteAgent:
    """Drives bench.server_agent on a separate server host, so the load
    generator (this process) and the server no longer share a CPU."""

    def __init__(self, url: str, token: str | None = None):
        self.url = url.rstrip("/")
        self.host = httpx.URL(self.url).host
        self.headers = {"X-Agent-Token": token or os.environ.get("PQ_SHIELD_AGENT_TOKEN", "")}

    def _post(self, path: str, body: dict | None = None) -> dict:
        r = httpx.post(f"{self.url}{path}", json=body or {}, headers=self.headers, timeout=30.0)
        r.raise_for_status()
        return r.json()

    def info(self) -> dict:
        r = httpx.get(f"{self.url}/info", headers=self.headers, timeout=10.0)
        r.raise_for_status()
        return r.json()

    def start(self, config_key: str, port: int, env: dict) -> int:
        return self._post("/start", {"config": config_key, "port": port, "env": env})["pid"]

    def stop(self) -> None:
        self._post("/stop")

    def sampler_start(self) -> None:
        self._post("/sampler/start")

    def sampler_summary(self) -> dict:
        return self._post("/sampler/summary")


def _wait_healthy(base_url: str, timeout_s: float = 20.0) -> None:
    deadline = time.time() + timeout_s
    last_err = None
    while time.time() < deadline:
        try:
            resp = httpx.get(f"{base_url}/healthz", timeout=2.0)
            if resp.status_code == 200:
                return
        except Exception as exc:
            last_err = exc
        time.sleep(0.3)
    raise RuntimeError(f"Server at {base_url} did not become healthy: {last_err}")


def _stop_server(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


def run_full_sweep(
    configs: list[str],
    concurrency_levels: list[int],
    repetitions: int,
    requests_per_concurrency: int,
    min_requests: int,
    port: int,
    raw_dir: str,
    log_dir: str,
    summary_dir: str | None = None,
    payload_profile: str = "tabular_small",
    network_profile: str = "localhost",
    requests_per_handshake: int = 1,
    auth_handshake: bool = False,
    remote_agent: str | None = None,
) -> list[dict]:
    """remote_agent: URL of bench.server_agent on a separate server host.
    The servers then run there and only the load generator runs here."""
    os.makedirs(raw_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)
    summary_dir = summary_dir or os.path.join(REPO_ROOT, "results", "sweep_summaries")
    os.makedirs(summary_dir, exist_ok=True)
    agent = RemoteAgent(remote_agent) if remote_agent else None
    server_url = f"http://{agent.host}:{port}" if agent else f"http://127.0.0.1:{port}"
    netem = NETWORK_PROFILES[network_profile]
    if agent and netem:
        raise ValueError("network emulation is local-only; use the physical link for two-host runs")
    host_info = dict(HOST_INFO)
    if agent:
        remote = agent.info()
        host_info = {"client_" + k: v for k, v in HOST_INFO.items()}
        host_info.update({k: v for k, v in remote.items() if k.startswith("host_")})
        host_info["two_host"] = True
    # With a network profile, the load generator talks to the emulating proxy
    # (bench.netem_proxy) and the proxy to the server; health checks still go
    # straight to the server.
    base_url = f"http://127.0.0.1:{port + 1000}" if netem else server_url
    all_cell_summaries = []
    run_id = new_run_id()
    print(f"run_id={run_id} network_profile={network_profile}", flush=True)

    extra_env = {"PQ_SHIELD_PAYLOAD_PROFILE": payload_profile}
    if auth_handshake:
        extra_env["PQ_SHIELD_AUTH_HANDSHAKE"] = "1"
    # Also set it in *this* process's environment: run_sweep_cell's client-side
    # request generation (model.profiles.registry.get_profile()) runs in-process
    # here, not in the server subprocess, so both must agree on the profile.
    os.environ["PQ_SHIELD_PAYLOAD_PROFILE"] = payload_profile

    for config_key in configs:
        log_path = os.path.join(log_dir, f"server-{config_key}.log")
        print(f"\n=== Starting server: {config_key} ({SERVER_MODULES[config_key]}), "
              f"payload_profile={payload_profile} ===", flush=True)
        if agent:
            proc = None
            remote_pid = agent.start(config_key, port, extra_env)
        else:
            proc = _start_server(config_key, port, log_path, extra_env=extra_env)
        proxy = None
        try:
            _wait_healthy(server_url, timeout_s=60.0 if agent else 20.0)
            print(f"Server healthy (pid={remote_pid if agent else proc.pid}"
                  f"{' on ' + agent.host if agent else ''}).", flush=True)
            if netem:
                proxy = subprocess.Popen(
                    [PYTHON_BIN, "-m", "bench.netem_proxy", "--listen-port", str(port + 1000),
                     "--upstream-port", str(port), "--rtt-ms", str(netem["rtt_ms"]),
                     "--bandwidth-mbps", str(netem["bandwidth_mbps"])],
                    cwd=REPO_ROOT, start_new_session=True,
                )
                time.sleep(1.0)
                _wait_healthy(base_url)

            for concurrency in concurrency_levels:
                n_requests = max(min_requests, concurrency * requests_per_concurrency)
                for repetition in range(1, repetitions + 1):
                    # run_id (and payload profile) in the filename -- mirrors
                    # bench.streaming_runner. Without them, every later sweep
                    # (including a quick dashboard smoke test) silently overwrote
                    # the same {config}-c{N}-r{rep}.csv, leaving results/raw/ a
                    # mix of unrelated runs that analysis.aggregate then pooled.
                    net_tag = "" if network_profile == "localhost" else f"-net_{network_profile}"
                    rph_tag = "" if requests_per_handshake == 1 else f"-rph{requests_per_handshake}"
                    rph_tag += "-auth" if auth_handshake else ""
                    fname = (f"{config_key}-{payload_profile}{net_tag}{rph_tag}"
                             f"-c{concurrency}-r{repetition}-{run_id}.csv")
                    out_path = os.path.join(raw_dir, fname)
                    print(
                        f"  -> {config_key} | concurrency={concurrency} | rep={repetition} "
                        f"| requests={n_requests}",
                        flush=True,
                    )
                    if agent:
                        agent.sampler_start()
                    else:
                        sampler = ResourceSampler(pid=proc.pid, interval_s=0.25)
                        sampler.start()
                    t0 = time.perf_counter()
                    rows = asyncio.run(
                        run_sweep_cell(
                            base_url, _crypto_name(config_key), concurrency, n_requests, repetition,
                            run_id=run_id, requests_per_handshake=requests_per_handshake,
                            auth_handshake=auth_handshake,
                        )
                    )
                    wall_s = time.perf_counter() - t0
                    # server-process CPU%/RSS during this cell
                    resource_summary = agent.sampler_summary() if agent else sampler.summary()
                    for r in rows:
                        r["network_profile"] = network_profile
                    write_csv(rows, out_path)
                    n_errors = sum(1 for r in rows if r["error"])
                    summary = {
                        "run_id": run_id,
                        "run_type": "concurrency",  # distinguishes this from bench.streaming_runner's
                                                     # entries once both write into results/sweep_summaries/
                        "config": config_key,
                        "payload_profile": payload_profile,
                        "network_profile": network_profile,
                        "requests_per_handshake": requests_per_handshake,
                        "auth_handshake": auth_handshake,
                        **({f"net_{k}": v for k, v in netem.items()} if netem else {}),
                        "concurrency": concurrency,
                        "repetition": repetition,
                        "requests": n_requests,
                        **host_info,
                        "wall_seconds": wall_s,
                        "throughput_rps": len(rows) / wall_s if wall_s > 0 else None,
                        "n_errors": n_errors,
                        "output": out_path,
                        **resource_summary,
                    }
                    all_cell_summaries.append(summary)
                    cpu_mean = resource_summary.get("cpu_percent_mean")
                    cpu_str = f"{cpu_mean:.0f}% CPU" if cpu_mean is not None else "no CPU samples (cell too short)"
                    print(
                        f"     done in {wall_s:.2f}s, {summary['throughput_rps']:.1f} req/s, "
                        f"{n_errors} errors, server {cpu_str} -> {out_path}",
                        flush=True,
                    )
        finally:
            if proxy is not None:
                _stop_server(proxy)
            print(f"Stopping server: {config_key}", flush=True)
            if agent:
                agent.stop()
            else:
                _stop_server(proc)
            time.sleep(1.0)

    if all_cell_summaries:
        summary_path = os.path.join(summary_dir, f"{run_id}.json")
        with open(summary_path, "w") as f:
            json.dump(all_cell_summaries, f, indent=2)
        print(f"\nWrote per-cell summary (incl. resource usage) to {summary_path}", flush=True)

    return all_cell_summaries


def _crypto_name(config_key: str) -> str:
    return {"control": "control", "control-2rt": "control_2rt", "classical": "classical",
            "classical-ecdhe": "classical_ecdhe",
            "hybrid": "hybrid", "hybrid-kex": "hybrid_kex", "full-pqc": "full_pqc",
            "hybrid-kex-pq": "hybrid_kex_pq"}[
        config_key
    ]


def main():
    parser = argparse.ArgumentParser(description="PQ-Shield full benchmark matrix orchestrator")
    parser.add_argument("--configs", default="control,control-2rt,classical,classical-ecdhe,hybrid,hybrid-kex,"
                                              "full-pqc,hybrid-kex-pq")
    parser.add_argument("--concurrency", default="10,100,1000")
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--requests-per-concurrency", type=int, default=10)
    parser.add_argument("--min-requests", type=int, default=50)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--raw-dir", default=os.path.join(REPO_ROOT, "results", "raw"))
    parser.add_argument("--log-dir", default=os.path.join(REPO_ROOT, "results", "server_logs"))
    parser.add_argument("--summary-out", default=os.path.join(REPO_ROOT, "results", "sweep_summary.json"))
    parser.add_argument(
        "--payload-profile", default="tabular_small",
        choices=["tabular_small", "image_cnn", "embedding", "llm_completion"],
    )
    parser.add_argument("--network-profile", default="localhost", choices=list(NETWORK_PROFILES),
                        help="Emulated network path between client and server (bench.netem_proxy)")
    parser.add_argument("--requests-per-handshake", type=int, default=1,
                        help="Session resumption: requests served per key exchange (1 = fresh exchange "
                             "per request, the default worst case)")
    parser.add_argument("--auth-handshake", action="store_true",
                        help="Servers sign each handshake transcript with an identity key and clients verify it "
                             "under the pinned key (crypto/handshake_auth.py)")
    parser.add_argument("--remote-agent", default=None,
                        help="URL of bench.server_agent on a separate server host (two-host run); "
                             "the shared secret comes from PQ_SHIELD_AGENT_TOKEN")
    args = parser.parse_args()

    configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    concurrency_levels = [int(c.strip()) for c in args.concurrency.split(",") if c.strip()]

    summaries = run_full_sweep(
        configs=configs,
        concurrency_levels=concurrency_levels,
        repetitions=args.repetitions,
        requests_per_concurrency=args.requests_per_concurrency,
        min_requests=args.min_requests,
        port=args.port,
        raw_dir=args.raw_dir,
        log_dir=args.log_dir,
        payload_profile=args.payload_profile,
        network_profile=args.network_profile,
        requests_per_handshake=args.requests_per_handshake,
        auth_handshake=args.auth_handshake,
        remote_agent=args.remote_agent,
    )

    os.makedirs(os.path.dirname(args.summary_out), exist_ok=True)
    with open(args.summary_out, "w") as f:
        json.dump(summaries, f, indent=2)
    print(f"\nWrote sweep summary to {args.summary_out}")


if __name__ == "__main__":
    main()

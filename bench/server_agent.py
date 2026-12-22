"""Server-side agent for two-host runs: the load generator on one machine,
every configuration's server on another (reviewers R3.6 / R4.3).

Run this on the SERVER host:

    PQ_SHIELD_AGENT_TOKEN=<shared secret> python -m bench.server_agent --listen 0.0.0.0:7999

and on the LOAD-GENERATOR host pass the agent's address to the sweep:

    PQ_SHIELD_AGENT_TOKEN=<same secret> python -m bench.paper_runs --steps 25 \
        --remote-agent http://<server-host>:7999

For each configuration the load generator asks the agent to start that
configuration's server (bound to 0.0.0.0 on the requested port), to start
and read the server-process CPU/RSS sampler around each cell, and to stop it
-- the same sequence bench.orchestrator runs locally, so only the location
of the client changes.

The agent only ever starts the uvicorn modules in bench.orchestrator's
SERVER_MODULES, passes through only an allow-list of environment variables,
and rejects any request without the shared token. It is meant for a private
LAN between two lab machines, not for an exposed network.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import platform
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from bench.orchestrator import HOST_INFO, PYTHON_BIN, REPO_ROOT, SERVER_MODULES, _stop_server
from crypto.instrumentation import ResourceSampler

ENV_ALLOW = {"PQ_SHIELD_PAYLOAD_PROFILE", "PQ_SHIELD_AUTH_HANDSHAKE"}
LOG_DIR = os.path.join(REPO_ROOT, "results", "server_logs")

_state: dict = {"proc": None, "sampler": None, "config": None}


def _start(config: str, port: int, env_in: dict) -> dict:
    if config not in SERVER_MODULES:
        raise ValueError(f"unknown config {config!r}")
    if not (1024 <= port <= 65535):
        raise ValueError("port out of range")
    if _state["proc"] is not None:
        _stop()
    env = os.environ.copy()
    env.update({k: str(v) for k, v in env_in.items() if k in ENV_ALLOW})
    os.makedirs(LOG_DIR, exist_ok=True)
    log_f = open(os.path.join(LOG_DIR, f"remote-server-{config}.log"), "w")
    proc = subprocess.Popen(
        [PYTHON_BIN, "-m", "uvicorn", SERVER_MODULES[config], "--host", "0.0.0.0", "--port", str(port),
         "--log-level", "warning"],
        env=env, stdout=log_f, stderr=subprocess.STDOUT, cwd=REPO_ROOT, start_new_session=True)
    _state.update(proc=proc, config=config)
    return {"pid": proc.pid}


def _stop() -> dict:
    if _state["sampler"] is not None:
        _state["sampler"].summary()
        _state["sampler"] = None
    if _state["proc"] is not None:
        _stop_server(_state["proc"])
    _state.update(proc=None, config=None)
    return {"stopped": True}


class Handler(BaseHTTPRequestHandler):
    token: str = ""

    def _reply(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self) -> bool:
        return hmac.compare_digest(self.headers.get("X-Agent-Token", ""), self.token)

    def do_GET(self) -> None:  # noqa: N802
        if not self._authorized():
            return self._reply(403, {"error": "bad token"})
        if self.path == "/info":
            return self._reply(200, {**HOST_INFO, "host_node": platform.node(), "config": _state["config"]})
        self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._authorized():
            return self._reply(403, {"error": "bad token"})
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        try:
            if self.path == "/start":
                return self._reply(200, _start(body["config"], int(body["port"]), body.get("env", {})))
            if self.path == "/stop":
                return self._reply(200, _stop())
            if self.path == "/sampler/start":
                if _state["proc"] is None:
                    raise ValueError("no server running")
                s = ResourceSampler(pid=_state["proc"].pid, interval_s=0.25)
                s.start()
                _state["sampler"] = s
                return self._reply(200, {"ok": True})
            if self.path == "/sampler/summary":
                s, _state["sampler"] = _state["sampler"], None
                return self._reply(200, s.summary() if s else {})
        except (KeyError, ValueError) as exc:
            return self._reply(400, {"error": str(exc)})
        self._reply(404, {"error": "not found"})

    def log_message(self, fmt, *args) -> None:  # quiet
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="PQ-Shield server agent for two-host runs")
    ap.add_argument("--listen", default="0.0.0.0:7999")
    args = ap.parse_args()
    token = os.environ.get("PQ_SHIELD_AGENT_TOKEN", "")
    if len(token) < 16:
        raise SystemExit("Set PQ_SHIELD_AGENT_TOKEN to a shared secret of at least 16 characters.")
    Handler.token = token
    host, port = args.listen.rsplit(":", 1)
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    print(f"server agent listening on {args.listen}", flush=True)
    try:
        srv.serve_forever()
    finally:
        _stop()


if __name__ == "__main__":
    main()

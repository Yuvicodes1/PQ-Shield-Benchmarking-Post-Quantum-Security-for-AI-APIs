"""Per-configuration detail panel for the Home page: what the configuration is
and why it is in the study, its construction and message sizes, its security
properties, and its measured results from the paper runs."""

from __future__ import annotations

import html

import numpy as np
import pandas as pd
import streamlit as st

from webapp import data_loader as dl
from webapp import findings as fd
from webapp import ui

INFO = {
    "control": dict(
        summary="No cryptography at all: one plain HTTP request to the inference endpoint.",
        role="The zero-overhead floor. Every protected configuration is also compared with it, but the comparison "
             "mixes protocol and cryptography, because a protected transaction makes two requests.",
        sizes=[("Request / response", "plain JSON, no keys or signatures")],
        module="api/server.py", server="uvicorn api.server:app",
    ),
    "control_2rt": dict(
        summary="No cryptography, but the same two HTTP requests as a protected transaction: a handshake request, "
                "then the inference request.",
        role="The matched-protocol control. Protected minus Control-2RT is the cryptographic overhead alone; "
             "Control-2RT minus Control is the cost of the extra round trip.",
        sizes=[("Handshake", "a random identifier only")],
        module="api/server.py (GET /handshake) · bench/runner.py", server="uvicorn api.server:app",
    ),
    "classical": dict(
        summary="RSA-2048-OAEP key transport with a fresh RSA key pair generated for every handshake, and ECDSA "
                "P-256 response signatures.",
        role="A legacy worst case, not the classical baseline: no production system generates RSA keys per "
             "handshake, and TLS 1.3 removed RSA key transport. It shows what key-generation cost does under load.",
        sizes=[("Server key share", "RSA-2048 public key (DER, ≈294 B)"), ("Client key share", "256 B OAEP ciphertext"),
               ("Signature", "≈71 B ECDSA (DER)")],
        module="crypto/classical.py", server="uvicorn api.server_config_a:app",
        caveat="Generating an RSA-2048 key takes ~63 ms (median) — 6,000× ML-KEM-768 key generation.",
    ),
    "classical_ecdhe": dict(
        summary="Ephemeral X25519 key agreement with ECDSA P-256 signatures — the classical key-establishment "
                "primitive used by modern TLS.",
        role="The realistic classical baseline. It has the same signature code as Hybrid, so the step to Hybrid "
             "changes exactly one thing: X25519 → ML-KEM-768.",
        sizes=[("Key shares", "32 B X25519 each way"), ("Signature", "≈71 B ECDSA (DER)")],
        module="crypto/classical_ecdhe.py", server="uvicorn api.server_config_ecdhe:app",
    ),
    "hybrid": dict(
        summary="ML-KEM-768 (FIPS 203) key encapsulation with classical ECDSA P-256 signatures.",
        role="Post-quantum key exchange, classical authentication — protects recorded traffic against a future "
             "quantum computer, but signatures could be forged once one exists.",
        sizes=[("Server key share", "1,184 B ML-KEM-768 encapsulation key"), ("Client key share", "1,088 B ciphertext"),
               ("Signature", "≈71 B ECDSA (DER)")],
        module="crypto/hybrid.py", server="uvicorn api.server_config_b:app",
        caveat="“Hybrid” here means PQ key exchange + classical signatures. In TLS usage, “hybrid” usually means "
               "X25519 + ML-KEM inside the key exchange — that is Hybrid-KEX.",
    ),
    "hybrid_kex": dict(
        summary="The X25519MLKEM768 hybrid key exchange that browsers and CDNs negotiate today, with ECDSA P-256 "
                "signatures.",
        role="Key establishment that stays secure unless both X25519 and ML-KEM-768 are broken — a hedge against "
             "a flaw in ML-KEM itself. Classical-ECDHE → Hybrid-KEX is the migration step deployed on the web.",
        sizes=[("Server key share", "1,216 B (ML-KEM key ‖ X25519)"), ("Client key share", "1,120 B (ciphertext ‖ X25519)"),
               ("Signature", "≈71 B ECDSA (DER)")],
        module="crypto/hybrid_kex.py", server="uvicorn api.server_config_hybridkex:app",
        caveat="Its concurrency data come from a supplementary run on the same host and day.",
    ),
    "full_pqc": dict(
        summary="ML-KEM-768 key encapsulation with ML-DSA-65 (FIPS 204) signatures — post-quantum on both axes.",
        role="Protects recorded traffic and gives quantum-resistant authenticity. Its cost is bytes: a 3,309 B "
             "signature, which matters when many signatures are sent (per-chunk streaming).",
        sizes=[("Server key share", "1,184 B ML-KEM-768 encapsulation key"), ("Client key share", "1,088 B ciphertext"),
               ("Signing key", "1,952 B ML-DSA-65 public key"), ("Signature", "3,309 B ML-DSA-65")],
        module="crypto/full_pqc.py", server="uvicorn api.server_config_c:app",
    ),
    "hybrid_kex_pq": dict(
        summary="X25519MLKEM768 key exchange with ML-DSA-65 signatures — post-quantum on both axes and hedged in "
                "the key exchange.",
        role="The only configuration with all three security properties the study tracks. Relative to Full PQC it "
             "adds X25519 to the key exchange; relative to Hybrid-KEX it swaps ECDSA for ML-DSA-65.",
        sizes=[("Server key share", "1,216 B (ML-KEM key ‖ X25519)"), ("Client key share", "1,120 B (ciphertext ‖ X25519)"),
               ("Signing key", "1,952 B ML-DSA-65 public key"), ("Signature", "3,309 B ML-DSA-65")],
        module="crypto/hybrid_kex_pq.py", server="uvicorn api.server_config_hybridkexpq:app",
        caveat="Added in revision: absent from the payload, network and session-reuse sweeps, and its concurrency "
               "data come from a separate, later run. The least-measured configuration.",
    ),
}

PROP_TEXT = {
    "KEX vs CRQC": "Recorded traffic stays confidential even after a quantum computer can break RSA/X25519.",
    "KEX hedged": "Key establishment survives a break of ML-KEM (true for classical schemes, which do not use it).",
    "Sig vs CRQC": "Signatures cannot be forged by a quantum computer.",
}


def _primitive_rows(cfg: str) -> list[dict]:
    pb = dl.load_primitive_bench()
    if not pb:
        return []
    c, k, d = pb.get("classical", {}), pb.get("ml_kem_768", {}), pb.get("ml_dsa_65", {})
    pick = {
        "classical": [("RSA-2048 key generation", c.get("rsa2048_keygen")), ("RSA-OAEP decrypt", c.get("rsa2048_oaep_decrypt")),
                      ("ECDSA sign", c.get("ecdsa_p256_sign")), ("ECDSA verify", c.get("ecdsa_p256_verify"))],
        "classical_ecdhe": [("X25519 key generation", c.get("x25519_keygen")), ("X25519 exchange", c.get("x25519_exchange")),
                            ("ECDSA sign", c.get("ecdsa_p256_sign")), ("ECDSA verify", c.get("ecdsa_p256_verify"))],
        "hybrid": [("ML-KEM-768 key generation", k.get("keygen")), ("ML-KEM-768 decapsulation", k.get("decaps")),
                   ("ECDSA sign", c.get("ecdsa_p256_sign")), ("ECDSA verify", c.get("ecdsa_p256_verify"))],
        "hybrid_kex": [("ML-KEM-768 key generation", k.get("keygen")), ("X25519 exchange", c.get("x25519_exchange")),
                       ("ECDSA sign", c.get("ecdsa_p256_sign")), ("ECDSA verify", c.get("ecdsa_p256_verify"))],
        "full_pqc": [("ML-KEM-768 key generation", k.get("keygen")), ("ML-KEM-768 decapsulation", k.get("decaps")),
                     ("ML-DSA-65 sign", d.get("sign")), ("ML-DSA-65 verify", d.get("verify"))],
        "hybrid_kex_pq": [("ML-KEM-768 key generation", k.get("keygen")), ("X25519 exchange", c.get("x25519_exchange")),
                          ("ML-DSA-65 sign", d.get("sign")), ("ML-DSA-65 verify", d.get("verify"))],
    }.get(cfg, [])
    return [{"Operation": n, "Median (µs)": v["median_us"], "Ops/s": v["ops_per_second"]} for n, v in pick if v]


def render(cfg: str) -> None:
    info = INFO[cfg]
    st.html(f"<div style='margin-bottom:.3rem'>{ui.chip(cfg)}</div>")
    st.markdown(f"**{info['summary']}**")
    st.markdown(info["role"])

    t_build, t_measured, t_code = st.tabs(["Construction", "Measured", "Code"])

    with t_build:
        c1, c2 = st.columns([1.2, 1])
        with c1:
            st.markdown("**Key exchange** · " + ui.KEX[cfg] + "  \n**Signature** · " + ui.SIG[cfg])
            for name, val in info["sizes"]:
                st.markdown(f"- {name}: {val}")
        with c2:
            if cfg in ui.KEX_PQ:
                for name, d in (("KEX vs CRQC", ui.KEX_PQ), ("KEX hedged", ui.KEX_HEDGED), ("Sig vs CRQC", ui.SIG_PQ)):
                    mark = "✅" if d[cfg] else "✗"
                    st.markdown(f"{mark} **{name}** — {PROP_TEXT[name]}")
            else:
                st.markdown("No cryptographic protection.")
        prim = _primitive_rows(cfg)
        if prim:
            st.markdown("**Primitive cost** (single process, back to back)")
            st.dataframe(pd.DataFrame(prim), hide_index=True, width="stretch",
                         column_config={"Median (µs)": st.column_config.NumberColumn(format="%,.1f"),
                                        "Ops/s": st.column_config.NumberColumn(format="%,.0f")})
        if info.get("caveat"):
            st.caption("⚠ " + info["caveat"])

    with t_measured:
        manifest = dl.load_manifest()
        with st.spinner("Loading results (cached after the first time)…"):
            conc = fd.concurrency(tuple(fd.concurrency_run_ids()))
        cards = []
        if conc is not None:
            s = conc["stats"]
            row10 = s[(s["config"] == cfg) & (s["concurrency"] == 10)]
            if not row10.empty:
                cards.append({"label": "Median latency, 10 connections", "value": f"{row10['median'].iloc[0]:,.1f} ms",
                              "sub": "end to end: handshake + request"})
            cmp = conc["cmp"]
            r = cmp[(cmp["config"] == cfg) & (cmp["reference"] == "control_2rt") & (cmp["concurrency"] == 10)]
            if not r.empty:
                r = r.iloc[0]
                cards.append({"label": "Cryptographic overhead", "value": f"{r['diff_ms']:+.1f} ms",
                              "sub": f"vs Control-2RT at 10 connections, 95% CI [{r['ci95_lo']:+.1f}, {r['ci95_hi']:+.1f}]"})
            e = cmp[(cmp["config"] == cfg) & (cmp["reference"] == "classical_ecdhe") & (cmp["concurrency"] == 10)]
            if not e.empty:
                e = e.iloc[0]
                lo, hi = 100 * e["ci90_lo"] / e["ref_median"], 100 * e["ci90_hi"] / e["ref_median"]
                cards.append({"label": "Equivalent to X25519 (±5%)?", "value": "Yes" if -5 < lo and hi < 5 else "Not shown",
                              "sub": f"{e['diff_pct']:+.1f}% [{lo:+.1f}, {hi:+.1f}] at 10 connections"})
        res = fd.paper_resources(tuple(fd.concurrency_run_ids()))
        if not res.empty:
            key = {v: k for k, v in dl.HYPHEN_TO_CRYPTO.items()}.get(cfg, cfg)
            g = res[(res["config"] == key) & (res["concurrency"] == 10)]["cpu_percent_mean"]
            if g.notna().any():
                cards.append({"label": "Server CPU, 10 connections", "value": f"{g.mean() / 100:.2f} cores"})
        hndl = {d["config"]: d for d in dl.load_hndl_summaries()}
        if cfg in hndl:
            h = hndl[cfg]
            cards.append({"label": "Bytes a passive recorder captures", "value": f"{h['bytes_per_request_mean']:,.0f} B",
                          "sub": "per transaction · " + ("decryptable by a future quantum computer"
                                                         if h["kex_decryptable_under_future_crqc"] else
                                                         "not decryptable by a future quantum computer")})
        sdf = fd.streaming(manifest.get("streaming"))
        if sdf is not None and cfg in set(sdf["config"]):
            n_max = sdf["max_tokens"].max()
            v = sdf[(sdf["config"] == cfg) & (sdf["max_tokens"] == n_max)]
            pc = v[v["strategy"] == "per_chunk"]["total_signature_bytes"].median()
            hc = v[v["strategy"] == "hash_chain"]["total_signature_bytes"].median()
            ttft = v[v["strategy"] == "hash_chain"]["ttft_ms"].median()
            cards.append({"label": f"Signatures per {n_max}-token stream", "value": f"{pc:,.0f} B",
                          "sub": f"per-chunk signing · {hc:,.0f} B with one hash-chain signature"})
            cards.append({"label": "Time to first token (Llama)", "value": f"{ttft:,.0f} ms",
                          "sub": "hash-chain or per-chunk; buffer-and-sign waits for the whole response"})
        ks = dl.load_key_substitution()
        if ks:
            un = [x for x in ks if x["config"] == cfg and x["mode"] == "unauthenticated" and x["variant"] == "substitute"]
            pn = [x for x in ks if x["config"] == cfg and x["mode"] == "pinned" and x["variant"] == "substitute"]
            if un and pn:
                cards.append({"label": "Key substitution attack", "value":
                              f"{un[0]['forged_response_accepted']}/{un[0]['n_valid']} forged",
                              "sub": f"accepted without handshake authentication; {pn[0]['accepted']}/{pn[0]['n_valid']} "
                                     "with a pinned identity key"})
        if cards:
            ui.kpi_cards(cards)
            st.caption("From the paper runs (`results/paper_runs.json`). Same numbers as the paper and the Key "
                       "findings page.")
        else:
            st.info("No measured results for this configuration on disk.")

    with t_code:
        st.markdown(f"- Implementation: `{info['module']}`")
        st.markdown("- Run its server:")
        st.code(f"{info['server']} --port 8000", language="bash")
        if cfg in ui.KEX_PQ:
            st.markdown("- With handshake authentication:")
            st.code(f"PQ_SHIELD_AUTH_HANDSHAKE=1 {info['server']} --port 8000", language="bash")
        st.page_link("views/live_demo.py", label="Try it in the live demo", icon=":material/bolt:")


@st.dialog("Configuration details", width="large")
def show(cfg: str) -> None:
    render(cfg)


def card_grid(configs: list[str], per_row: int = 4) -> None:
    """Configuration cards; each has a Details button that opens the panel."""
    for start in range(0, len(configs), per_row):
        cols = st.columns(per_row)
        for col, cfg in zip(cols, configs[start:start + per_row]):
            with col:
                with st.container(border=True, key=f"cfgcard_{cfg}"):
                    props = ""
                    if cfg in ui.KEX_PQ:
                        for name, d in (("KEX vs CRQC", ui.KEX_PQ), ("KEX hedged", ui.KEX_HEDGED), ("Sig vs CRQC", ui.SIG_PQ)):
                            props += (f'<span class="pq-prop {"pq-yes" if d[cfg] else "pq-no"}">'
                                      f'{"✓" if d[cfg] else "✗"} {name}</span>')
                    else:
                        props = '<span class="pq-prop pq-no">no cryptography</span>'
                    st.html(f"{ui.chip(cfg)}<div class='pq-kpi-sub' style='margin:.45rem 0 .3rem'>"
                            f"<b>Key exchange</b> {html.escape(ui.KEX[cfg])}<br><b>Signature</b> {html.escape(ui.SIG[cfg])}"
                            f"</div><div>{props}</div>")
                    if st.button("Details", key=f"cfgbtn_{cfg}", icon=":material/info:", type="tertiary"):
                        show(cfg)

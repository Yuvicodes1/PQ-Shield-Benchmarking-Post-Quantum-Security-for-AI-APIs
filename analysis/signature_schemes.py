"""Analytic extension of the signature-schedule results to other signature
schemes (reviewer R4.2) and to certificate-chain authentication (R1.3, R3.1).

Signature counts and bytes follow the analytic model exactly in every
measured cell (Section VI-B), so the byte cost of any schedule under any
scheme is (number of signatures) x |sigma|. Exposure does not depend on the
scheme at all -- only on where signatures fall.

    python -m analysis.signature_schemes            # writes paper/generated/tables/tab_sig_schemes.tex

Sizes are the standard parameter sets' fixed sizes in bytes (FN-DSA: the
padded signature format, which has a fixed length). ECDSA P-256 is DER and
varies by a byte or two; 71 B is the median this harness measured.
"""

from __future__ import annotations

import argparse
import math
import os

# name: (standard, NIST category, public key B, signature B)
SCHEMES = [
    ("ECDSA P-256", "FIPS 186-5", "--", 64, 71),
    ("Ed25519", "FIPS 186-5", "--", 32, 64),
    ("ML-DSA-44", "FIPS 204", "2", 1312, 2420),
    ("ML-DSA-65", "FIPS 204", "3", 1952, 3309),
    ("ML-DSA-87", "FIPS 204", "5", 2592, 4627),
    ("FN-DSA-512", "FN-DSA (Falcon)", "1", 897, 666),
    ("FN-DSA-1024", "FN-DSA (Falcon)", "5", 1793, 1280),
    ("SLH-DSA-SHA2-128s", "FIPS 205", "1", 32, 7856),
    ("SLH-DSA-SHA2-128f", "FIPS 205", "1", 32, 17088),
    ("SLH-DSA-SHA2-192s", "FIPS 205", "3", 48, 16224),
]

N_CHUNKS = 40  # 200 tokens in 5-token chunks, as in Section VI-B
CERT_OVERHEAD = 300  # names, validity, extensions, algorithm identifiers: a rough per-certificate allowance


def n_sigs(n: int, k: int | None, merged: bool) -> int:
    """Signatures per stream: per-chunk is k=1. Separate terminal record:
    floor(n/k) + 1; merged into the last chunk: ceil(n/k)."""
    if k is None:
        return 1
    return math.ceil(n / k) if merged else n // k + 1


def b64(nbytes: int) -> int:
    return 4 * math.ceil(nbytes / 3)


def chain_bytes(pk: int, sig: int, depth: int = 2) -> int:
    """Leaf + intermediate certificates, each carrying a public key and its
    issuer's signature, plus the handshake (CertificateVerify-style)
    signature. Same scheme at every level; the root is not sent."""
    return depth * (pk + sig + CERT_OVERHEAD) + sig


def rows(n: int = N_CHUNKS) -> list[dict]:
    out = []
    for name, std, cat, pk, sig in SCHEMES:
        r = {"scheme": name, "standard": std, "category": cat, "pk": pk, "sig": sig}
        for label, k, merged in (("k1", 1, False), ("k1m", 1, True), ("k5", 5, False), ("k5m", 5, True),
                                 ("k20", 20, False), ("kinf", None, False)):
            r[label] = n_sigs(n, k, merged) * sig
        r["k1_wire"] = n_sigs(n, 1, False) * b64(sig)
        r["chain"] = chain_bytes(pk, sig)
        r["pinned"] = sig  # pinned identity key: one transcript signature per handshake
        out.append(r)
    return out


def latex(rs: list[dict]) -> str:
    f = lambda v: f"{v:,}"
    lines = [r"\begin{table*}[t]", r"\centering",
             r"\caption{Signature bytes for a 200-token stream (40 five-token chunks) under other standardized "
             r"signature schemes, from the analytic model $\lceil n/k\rceil\,|\sigma|$ (terminal record merged into "
             r"the last chunk) or $(\lfloor n/k\rfloor+1)\,|\sigma|$ (separate terminal record), which matched every "
             r"measured cell exactly (Sections~VI-B and VII). Exposure depends only on $k$, not on the scheme. "
             r"``Wire'': per-chunk signatures as base64 inside SSE events, as PQ-Shield sends them. Handshake "
             r"authentication: one transcript signature under a pinned key, against an estimated two-certificate "
             r"chain (leaf and intermediate, each with a public key, its issuer's signature, and "
             fr"$\approx${CERT_OVERHEAD}\,B of other fields) plus the transcript signature.}}",
             r"\label{tab:sig_schemes}", r"\setlength{\tabcolsep}{3pt}", r"\footnotesize",
             r"\begin{tabular}{@{}lcrrrrrrrrrr@{}}", r"\toprule",
             r" & & & & \multicolumn{6}{c}{Signature bytes per 200-token stream} & "
             r"\multicolumn{2}{c}{Handshake auth.\ (B)} \\",
             r"\cmidrule(lr){5-10}\cmidrule(l){11-12}",
             r"Scheme & Cat. & $|pk|$ & $|\sigma|$ & $k{=}1$ & $k{=}1$ merged & wire $k{=}1$ & $k{=}5$ & "
             r"$k{=}5$ merged & $k{=}\infty$ & pinned & chain \\", r"\midrule"]
    for r in rs:
        lines.append(f"{r['scheme']} & {r['category']} & {f(r['pk'])} & {f(r['sig'])} & {f(r['k1'])} & "
                     f"{f(r['k1m'])} & {f(r['k1_wire'])} & {f(r['k5'])} & {f(r['k5m'])} & {f(r['kinf'])} & "
                     f"{f(r['pinned'])} & {f(r['chain'])} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table*}", ""]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--output-dir", default=os.path.join("paper", "generated"))
    args = ap.parse_args()
    rs = rows()
    os.makedirs(os.path.join(args.output_dir, "tables"), exist_ok=True)
    with open(os.path.join(args.output_dir, "tables", "tab_sig_schemes.tex"), "w") as fh:
        fh.write(latex(rs))
    for r in rs:
        print(f"{r['scheme']:<19} sig={r['sig']:>6,}  k=1 {r['k1']:>9,}  merged {r['k1m']:>9,}  "
              f"wire {r['k1_wire']:>9,}  k=5 {r['k5']:>7,}  k=5m {r['k5m']:>7,}  k=inf {r['kinf']:>6,}  "
              f"chain {r['chain']:>6,}")


if __name__ == "__main__":
    main()

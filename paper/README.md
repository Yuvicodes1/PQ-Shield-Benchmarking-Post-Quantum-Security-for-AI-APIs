# Paper: Post-Quantum Signature Schedules for Streaming LLM Inference

IEEE Access manuscript Access-2026-51736, revised December 2026.

```
paper/
  ieee_access/
    pq_shield_access.tex     the manuscript (edited directly)
    tables/, figures/        the tables and figures it includes (see the map below)
    diagrams/                system_overview, transaction_sequence (SVG source + PDF)
    build.py                 compile locally and write the Overleaf zip
    *.cls, *.sty, t1-*, *.png  IEEE's ACCESS LaTeX template files (unmodified)
  generated/                 what the analysis scripts write: figures (PDF), tables, key numbers
  environment.json           host and software, October 2026 campaign (captured by bench.paper_runs)
  environment_round3.json    host and software, December 2026 campaign
```

## Build the manuscript

```bash
python paper/ieee_access/build.py   # -> pq_shield_access.pdf and pq_shield_access_overleaf.zip (needs tectonic)
```

The class needs pdfLaTeX for its fonts; the local build applies a small XeTeX
shim in a temporary copy, and the Overleaf zip holds the unpatched files
(upload it to Overleaf and compile with pdfLaTeX). The PDF and the zip are
build outputs and are not tracked.

## Regenerate the figures and tables

With the raw rows from the `ieee-access-r1` release unpacked into `results/`
(see the main README):

```bash
python -m analysis.paper_figures --round3   # figures, most tables, key_numbers.md
python -m analysis.revision3                # tab_r3_*.tex, r3_numbers.md
python -m analysis.signature_schemes        # tab_sig_schemes.tex
git status --short paper/generated          # no output: identical to the committed files
```

All three read the run identifiers in `results/paper_runs.json`. The outputs
are deterministic, so a rerun on the same data reproduces the committed files
byte for byte. `key_numbers.md` names the run behind each experiment and lists
the numbers the text quotes; `r3_numbers.md` does the same for the revision's
streaming and campaign tables. Without `--round3`, `analysis.paper_figures`
reproduces the October 2026 campaign of the submitted manuscript instead.

## Where each table and figure comes from

"Copied" means the file in `ieee_access/` is identical to the one in
`generated/`. "Condensed" means the manuscript table keeps a subset of a
generated table's rows or columns, or rounds its values, with no other change
to the data. "Edited caption" means the data are as generated and only the
caption or number formatting differs.

| Manuscript | File in `ieee_access/` | Source |
|---|---|---|
| Table 1 Related work | inline | literature |
| Table 2 Configurations | inline | `crypto/registry.py` |
| Table 3 Serialization | `tables/tab_serialization.tex` | hand-written from `crypto/streaming.py` |
| Table 4 Environment | `tables/tab_environment.tex` | hand-written from `environment.json`, `environment_round3.json` |
| Table 5 Streaming strategies | `tables/tab_streaming.tex` | condensed from `generated/tables/tab_streaming.tex` (October streaming sweep) |
| Table 6 Release policies, merged terminal record | `tables/tab_release.tex` | condensed from `generated/tables/tab_r3_release.tex` |
| Table 7 Streaming over emulated paths | `tables/tab_stream_network.tex` | condensed from `generated/tables/tab_r3_network.tex` |
| Table 8 Chunk size and length | `tables/tab_chunks.tex` | condensed from `generated/tables/tab_r3_chunks.tex` (ratios rounded) |
| Table 9 Signing cost | `tables/tab_timing.tex` | copied from `generated/tables/tab_timing.tex` |
| Table 10 Attack campaign | `tables/tab_campaign.tex` | copied from `generated/tables/tab_campaign.tex` |
| Table 11 Key substitution | `tables/tab_keysub.tex` | copied from `generated/tables/tab_keysub.tex` |
| Table 12 Handshake authentication cost | `tables/tab_authcost.tex` | copied from `generated/tables/tab_authcost.tex` |
| Table 13 Tampering | `tables/tab_threats.tex` | copied from `generated/tables/tab_threats.tex` |
| Table 14 Concurrency | `tables/tab_concurrency.tex` | copied from `generated/tables/tab_concurrency.tex` |
| Table 15 Equivalence | `tables/tab_equivalence.tex` | copied from `generated/tables/tab_equivalence.tex` |
| Table 16 Payload shape | `tables/tab_payload_profiles.tex` | copied from `generated/tables/tab_payload_profiles.tex` |
| Table 17 NIST ACVP results | inline | `results/validation/nist_kat.json` (`python -m validation.nist_kat`) |
| Table 18 Primitive benchmark | `tables/tab_primitives.tex` | `generated/tables/tab_primitives.tex`, edited caption |
| Table 19 Decision summary | `tables/tab_dominance.tex` | copied from `generated/tables/tab_dominance.tex` |
| Table 20 Other signature schemes | `tables/tab_sig_schemes.tex` | `generated/tables/tab_sig_schemes.tex`, edited caption |
| Table 21 Recommendations | inline | the paper's discussion |
| Fig. 1 Architecture | `diagrams/system_overview.pdf` | drawn (SVG source alongside) |
| Fig. 2 One transaction | `diagrams/transaction_sequence.pdf` | drawn (SVG source alongside) |
| Fig. 3 Streaming strategies | `figures/fig_streaming_strategies.pdf` | copied from `generated/figures/` |
| Fig. 4 Checkpointed hash chains | `figures/fig_checkpoint_frontier.pdf` | copied from `generated/figures/` |
| Fig. 5 Wire bytes | `figures/fig_wire_bytes.pdf` | copied from `generated/figures/` |
| Fig. 6 Streaming HNDL | `figures/fig_streaming_hndl.pdf` | copied from `generated/figures/` |
| Fig. 7 Concurrency | `figures/fig_concurrency_latency.pdf` | copied from `generated/figures/` |
| Fig. 8 Network paths | `figures/fig_network_conditions.pdf` | copied from `generated/figures/` |
| Fig. 9 Session reuse | `figures/fig_handshake_amortization.pdf` | copied from `generated/figures/` |

`generated/` also holds outputs the manuscript does not include
(`tab_checkpoint`, `tab_failures`, `tab_resources`, and three figures); their
numbers are quoted in the text where relevant and listed in `key_numbers.md`.

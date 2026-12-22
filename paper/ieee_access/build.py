"""Compiles the IEEE Access manuscript and packages it for Overleaf.

    python paper/ieee_access/build.py     # -> pq_shield_access.pdf and pq_shield_access_overleaf.zip

pq_shield_access.tex is the manuscript and is edited directly; tables/ and figures/ hold what it
includes (see paper/README.md for where each one comes from). The class, style, font and logo files are
IEEE's official ACCESS LaTeX template (May 2026, unmodified), for submission with pdfLaTeX, for
example on Overleaf.

The class needs pdfTeX for its fonts, so the local compile (tectonic, which is XeTeX-based) copies
everything into a temporary directory and applies a small XeTeX shim there (font maps via xdvipdfmx,
CMYK instead of the spot colour); the files in this folder and in the Overleaf zip are never patched.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT_TEX = HERE / "pq_shield_access.tex"


XETEX_SHIM = [
    ("\\ifpdf\n \\pdfmapfile{+ t1-times.map}\n \\pdfmapfile{+ t1-formata.map}\n \\pdfmapfile{+ t1-giovannistd.map}\n\\fi",
     "\\ifpdf\n \\pdfmapfile{+ t1-times.map}\n \\pdfmapfile{+ t1-formata.map}\n \\pdfmapfile{+ t1-giovannistd.map}\n"
     "\\else\n \\RequirePackage[T1]{fontenc}\n \\AtBeginDocument{\\special{pdf:mapfile t1-times.map}"
     "\\special{pdf:mapfile t1-formata.map}\\special{pdf:mapfile t1-giovannistd.map}}\n\\fi"),
    ("  \\RequirePackage{spotcolor}\n  \\NewSpotColorSpace{PANTONE}\n  \\AddSpotColor{PANTONE} {PANTONE3015C} "
     "{PANTONE\\SpotSpace 3015\\SpotSpace C} {1 0.3 0 0.2}\n  \\SetPageColorSpace{PANTONE}%\n"
     "  \\definecolor{accessblue}{spotcolor}{PANTONE3015C,1.0}%",
     "  \\definecolor{accessblue}{cmyk}{1,0.3,0,0.2}%"),
]


def compile_local(tex_name: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for item in HERE.iterdir():
            if item.is_dir():
                shutil.copytree(item, tmp / item.name)
            elif item.suffix != ".zip":
                shutil.copy2(item, tmp / item.name)
        cls = (tmp / "ieeeaccess.cls").read_text()
        for old, new in XETEX_SHIM:
            assert old in cls, "template class changed; update XETEX_SHIM"
            cls = cls.replace(old, new)
        (tmp / "ieeeaccess.cls").write_text(cls)
        res = subprocess.run(["tectonic", "-X", "compile", "--keep-intermediates", tex_name], cwd=tmp,
                             capture_output=True, text=True)
        log = res.stdout + res.stderr
        pdf = tmp / tex_name.replace(".tex", ".pdf")
        if res.returncode != 0 or not pdf.exists():
            raise SystemExit(log + "\nLaTeX build failed; the previous PDF was left unchanged.")
        shutil.copy2(pdf, HERE / pdf.name)
        return log


def overleaf_files() -> list[Path]:
    """Only what pdfLaTeX on Overleaf needs: the manuscript, the template's class, style, font and logo
    files, and the figures, diagrams and tables the manuscript actually loads."""
    tex = OUT_TEX.read_text()
    support = [OUT_TEX, HERE / "ieeeaccess.cls", HERE / "IEEEtran.cls", HERE / "spotcolor.sty",
               HERE / "logo.png", HERE / "notaglinelogo.png", HERE / "bullet.png"]
    support += sorted(HERE.glob("t1*.*"))
    used = []
    for name in sorted(set(re.findall(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]+)\}", tex))):
        hits = [HERE / d / name for d in ("figures", "diagrams") if (HERE / d / name).exists()]
        assert hits, f"figure {name} not found"
        used.append(hits[0])
    for name in sorted(set(re.findall(r"\\input\{(tables/[^}]+)\}", tex))):
        f = HERE / (name if name.endswith(".tex") else name + ".tex")
        assert f.exists(), f"table {f} not found"
        used.append(f)
    return support + used


def main() -> None:
    log = compile_local(OUT_TEX.name)
    issues = sorted({l.strip() for l in log.splitlines() if re.search(r"error|undefined", l, re.I)})
    print("\n".join(issues) if issues else "compiled without errors")
    zpath = HERE / "pq_shield_access_overleaf.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for f in overleaf_files():
            z.write(f, f.relative_to(HERE))
    print("wrote", OUT_TEX.with_suffix(".pdf").name, "and", zpath.name)


if __name__ == "__main__":
    main()

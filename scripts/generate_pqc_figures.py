from __future__ import annotations

import json
import math
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVAL_PATH = ROOT / "results" / "pqc-levis-evaluation.json"
JETSON_PATH = ROOT / "results" / "physical-jetson-pqc-evaluation.json"
IMAGES_DIR = ROOT / "paper" / "images"


def _compile_tikz_to_pdf(tikz_body: str, output_pdf: Path) -> None:
    tex = rf"""\documentclass[border=6pt]{{standalone}}
\usepackage{{tikz}}
\usetikzlibrary{{arrows.meta,positioning,fit,backgrounds,calc}}
\definecolor{{qteal}}{{HTML}}{{0F5C6E}}
\definecolor{{qcard}}{{HTML}}{{F3F8FA}}
\definecolor{{qfg}}{{HTML}}{{1B2631}}
\definecolor{{qmuted}}{{HTML}}{{4B5563}}
\definecolor{{qwire}}{{HTML}}{{7F8C8D}}
\definecolor{{qamber}}{{HTML}}{{9A3412}}
\definecolor{{qorange}}{{HTML}}{{FFF4E6}}
\definecolor{{qorangeborder}}{{HTML}}{{C2410C}}
\definecolor{{qgreen}}{{HTML}}{{ECFDF5}}
\definecolor{{qgreenborder}}{{HTML}}{{047857}}
\begin{{document}}
{tikz_body}
\end{{document}}
"""
    with tempfile.TemporaryDirectory(prefix="tikz-build-") as tmp:
        tmp_path = Path(tmp)
        tex_file = tmp_path / "fig.tex"
        tex_file.write_text(tex, encoding="utf-8")
        subprocess.run(
            ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "fig.tex"],
            cwd=str(tmp_path),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        output_pdf.parent.mkdir(parents=True, exist_ok=True)
        output_pdf.write_bytes((tmp_path / "fig.pdf").read_bytes())


def build_architecture_diagram() -> None:
    # Compact two-tier layout (~17.6 cm wide) so text scales legibly in MDPI print width (R1-A9)
    tikz = r"""
\begin{tikzpicture}[>=Stealth]
    % Layer 2 (top tier): Application Integrity & Enrollment Plane
    \node[draw=qteal, fill=qcard, text=qfg, minimum width=5.0cm, minimum height=2.55cm,
          rounded corners=4pt, font=\footnotesize, align=center, line width=1.0pt, inner sep=5pt] (prod) at (0,4.6)
          {\small\textbf{Layer 2: IoT Producer}\\[3pt]
           SHA-256 Record Chain +\\
           Crypto-Agile Signer (HMAC / Ed25519 /\\
           ML-DSA-44 / Hybrid) + $K$-Checkpointing};

    \node[draw=qteal, fill=qcard, text=qfg, minimum width=4.8cm, minimum height=2.55cm,
          rounded corners=4pt, font=\footnotesize, align=center, line width=1.0pt, inner sep=5pt] (ca) at (6.3,4.6)
          {\small\textbf{Layer 2: Enrollment CA}\\[3pt]
           Public-Key Registry (0 Secrets)\\
           ML-DSA-44/65/87 Bundles (v2)\\
           \& Ordered Delta Lineage};

    \node[draw=qgreenborder, fill=qgreen, text=qfg, minimum width=5.2cm, minimum height=2.55cm,
          rounded corners=4pt, font=\footnotesize, align=center, line width=1.0pt, inner sep=5pt] (verifier) at (12.7,4.6)
          {\small\textbf{Layer 2: Integrity Verifier}\\[3pt]
           Hash Linkage, $K$-Gap \& Batch Completeness\\
           Algorithm Downgrade Guard\\
           Trust Anchor / Validity / Freshness};

    % Layer 1 (bottom tier): Converged Levis v2 P2P-ICN Transport
    \node[draw=qorangeborder, fill=qorange, text=qfg, minimum width=6.4cm, minimum height=2.55cm,
          rounded corners=4pt, font=\footnotesize, align=center, line width=1.0pt, inner sep=5pt] (levis_tx) at (2.4,0)
          {\small\textbf{Layer 1: Levis v2 Sender}\\[3pt]
           BLAKE2b-224 Content-Name Hash (28\,B)\\
           39\,B Binary Header + RFC~1071 Checksum\\
           Strict $\le$1200\,B MTU Frag.\ + Binary AEAD (+33\,B)};

    \node[draw=qorangeborder, fill=qorange, text=qfg, minimum width=6.6cm, minimum height=2.55cm,
          rounded corners=4pt, font=\footnotesize, align=center, line width=1.0pt, inner sep=5pt] (levis_rx) at (12.1,0)
          {\small\textbf{Layer 1: Levis v2 Receiver / PoolGateway}\\[3pt]
           FIB Routing \& Bounded LRU ContentStore (CS)\\
           Reassembly + 18-Rule FlowState + 64-bit Replay\\
           Go / Python / TypeScript Wire Parity};

    % Vertical & horizontal protocol flows with clean label spacing
    \draw[->, qfg, thick] (prod.south) -- ([xshift=-2.4cm]levis_tx.north)
          node[midway, left=4pt, font=\footnotesize, qmuted, align=right] {SHA-256 chain\\+ $K$-tip sig};
    \draw[->, qfg, thick] (ca.south) -- ([xshift=1.8cm]levis_tx.north)
          node[midway, right=8pt, font=\footnotesize, qmuted, align=left] {Public-key v2\\bundle / delta};
    \draw[->, qfg, thick] (levis_tx.east) -- (levis_rx.west)
          node[midway, above=5pt, font=\footnotesize, qmuted, align=center] {39\,B hdr +\\MTU frags}
          node[midway, below=5pt, font=\footnotesize, qmuted, align=center] {TCP / UDP};
    \draw[->, qfg, thick] ([xshift=-0.4cm]levis_rx.north) -- ([xshift=-1.0cm]verifier.south)
          node[midway, left=4pt, font=\footnotesize, qmuted, align=right] {Reassembled\\Response};
    \draw[->, qgreenborder, thick, dashed] ([xshift=0.9cm]verifier.south) -- ([xshift=1.5cm]levis_rx.north)
          node[midway, right=4pt, font=\footnotesize, qgreenborder, align=left] {Levis Ack iff\\\texttt{report.ok}};
\end{tikzpicture}
"""
    _compile_tikz_to_pdf(tikz, IMAGES_DIR / "pqc-integrity-architecture.pdf")


def build_protocol_flow_diagram() -> None:
    # Authored via diagram-compiler protocol_flow layout with generous lifeline spacing
    tikz = r"""
\begin{tikzpicture}[scale=0.86, >=Stealth]
    \node[draw=qteal, fill=qcard, rounded corners=3pt, font=\footnotesize\bfseries, text=qteal, inner sep=5pt, align=center, minimum width=2.8cm] (p0) at (-6.9,0) {Enrollment CA};
    \draw[qwire, dashed] (-6.9,-0.55) -- (-6.9,-9.1);
    \node[draw=qteal, fill=qcard, rounded corners=3pt, font=\footnotesize\bfseries, text=qteal, inner sep=5pt, align=center, minimum width=3.1cm] (p1) at (-2.3,0) {IoT Producer\\[-1pt]\scriptsize(Go / Py / TS)};
    \draw[qwire, dashed] (-2.3,-0.55) -- (-2.3,-9.1);
    \node[draw=qorangeborder, fill=qorange, rounded corners=3pt, font=\footnotesize\bfseries, text=qorangeborder, inner sep=5pt, align=center, minimum width=3.0cm] (p2) at (2.3,0) {Levis v2 Network};
    \draw[qwire, dashed] (2.3,-0.55) -- (2.3,-9.1);
    \node[draw=qgreenborder, fill=qgreen, rounded corners=3pt, font=\footnotesize\bfseries, text=qgreenborder, inner sep=5pt, align=center, minimum width=3.1cm] (p3) at (6.9,0) {Integrity Verifier};
    \draw[qwire, dashed] (6.9,-0.55) -- (6.9,-9.1);

    \draw[->, qfg, thick] (-6.9,-1.3) -- (2.3,-1.3)
          node[midway, above=2pt, font=\scriptsize, qamber] {1. Publish v2 Bundle / Delta (ML-DSA-44, 0 secrets)};
    \draw[->, qfg, thick] (2.3,-2.25) -- (6.9,-2.25)
          node[midway, above=2pt, font=\scriptsize, qamber] {2. Fragmented Response ($0..F{-}1$)};
    \node[draw=qgreenborder, fill=qgreen, rounded corners=2pt, font=\tiny, text=qfg, align=center, inner sep=4pt]
          at (6.9,-3.1) {Verify CA ML-DSA-44 sig +\\ordered delta lineage};
    \draw[->, qfg, thick] (6.9,-4.05) -- (2.3,-4.05)
          node[midway, above=2pt, font=\scriptsize, qteal] {3. Levis Request (BLAKE2b-224, \texttt{flow\_id})};
    \draw[->, qfg, thick] (2.3,-5.0) -- (-2.3,-5.0)
          node[midway, above=2pt, font=\scriptsize, qteal] {4. Forward Request (\texttt{awaiting\_response})};
    \node[draw=qteal, fill=qcard, rounded corners=2pt, font=\tiny, text=qfg, align=center, inner sep=4pt]
          at (-2.3,-5.85) {Build $N$-record SHA-256 chain;\\sign every $K$-th tip (ML-DSA-44)};
    \draw[->, qfg, thick] (-2.3,-6.95) -- (2.3,-6.95)
          node[midway, above=2pt, font=\scriptsize, qamber] {5. Fragmented Response (1200\,B MTU)};
    \draw[->, qfg, thick] (2.3,-7.8) -- (6.9,-7.8)
          node[midway, above=2pt, font=\scriptsize, qamber] {6. Reassemble + \texttt{FlowState} + \texttt{verify\_chain\_report}};
    \draw[->, qgreenborder, thick] (6.9,-8.7) -- (-2.3,-8.7)
          node[midway, above=2pt, font=\scriptsize, qgreenborder] {7. Levis Acknowledgment (sent iff \texttt{report.ok == True})};
\end{tikzpicture}
"""
    _compile_tikz_to_pdf(tikz, IMAGES_DIR / "pqc-levis-protocol-flow.pdf")


def _svg_to_pdf(svg_content: str, output_pdf: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="svg-build-") as tmp:
        svg_path = Path(tmp) / "chart.svg"
        svg_path.write_text(svg_content, encoding="utf-8")
        output_pdf.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["rsvg-convert", "-f", "pdf", "-o", str(output_pdf), str(svg_path)],
            check=True,
        )


def build_fragmentation_and_amortization_figure(data: dict[str, Any]) -> None:
    """Two-panel figure: (a) Single-record MTU Fragmentation Cliff, (b) K-Amortization wire bytes/record."""
    exp2 = data["experiment_2_fragmentation_and_amortization"]
    cliff = exp2["single_record_cliff"]
    sweep = exp2["amortization_sweep"]

    W, H = 980, 445
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        "<style>",
        'text { font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #1f2937; }',
        ".title { font-size: 13.5px; font-weight: 700; }",
        ".axis { font-size: 10.5px; fill: #4b5563; }",
        ".val { font-size: 9px; font-weight: 600; fill: #111827; }",
        ".legend { font-size: 10px; }",
        "</style>",
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
    ]

    # Colors
    alg_colors = {
        "hmac-sha256": "#0f766e",
        "ed25519": "#2563eb",
        "ml-dsa-44": "#dc2626",
        "ed25519+ml-dsa-44": "#7c3aed",
        "slh-dsa-sha2-128s": "#d97706",
    }
    alg_labels = {
        "hmac-sha256": "HMAC-SHA256",
        "ed25519": "Ed25519",
        "ml-dsa-44": "ML-DSA-44",
        "ed25519+ml-dsa-44": "Hybrid (Ed+ML)",
        "slh-dsa-sha2-128s": "SLH-DSA-128s",
    }

    # --- Panel (a): Single-Record Fragmentation Cliff (log scale Y: 1..160) ---
    ax0, ay0, aw, ah = 62, 84, 405, 278
    parts.append(
        f'<text x="{ax0 + aw / 2:.1f}" y="24" text-anchor="middle" class="title">'
        "(a) Single-Record Levis Fragmentation Cliff by MTU</text>"
    )

    algs_a = ["hmac-sha256", "ed25519", "ml-dsa-44", "ed25519+ml-dsa-44", "slh-dsa-sha2-128s"]
    # Dedicated horizontal legend strip above Panel (a) -> ZERO overlap with bars/labels (R1-A9)
    parts.append(
        f'<rect x="{ax0}" y="35" width="{aw}" height="38" rx="4" fill="#f9fafb" stroke="#e5e7eb"/>'
    )
    leg_coords = [
        (ax0 + 10, 49, "hmac-sha256"),
        (ax0 + 128, 49, "ed25519"),
        (ax0 + 226, 49, "ml-dsa-44"),
        (ax0 + 10, 65, "ed25519+ml-dsa-44"),
        (ax0 + 160, 65, "slh-dsa-sha2-128s"),
    ]
    for lx, ly, alg in leg_coords:
        parts.append(
            f'<rect x="{lx}" y="{ly - 8}" width="10" height="10" rx="1.5" fill="{alg_colors[alg]}"/>'
        )
        parts.append(
            f'<text x="{lx + 15}" y="{ly + 1}" class="legend">{alg_labels[alg]}</text>'
        )

    parts.append(
        f'<rect x="{ax0}" y="{ay0}" width="{aw}" height="{ah}" fill="#f9fafb" stroke="#d1d5db" stroke-width="1"/>'
    )

    y_ticks_a = [1, 2, 5, 10, 25, 50, 125]
    max_log = math.log10(180.0)

    def y_log(v: float) -> float:
        return ay0 + ah - (math.log10(max(1.0, v)) / max_log) * ah

    for yt in y_ticks_a:
        yy = y_log(yt)
        parts.append(
            f'<line x1="{ax0}" y1="{yy:.1f}" x2="{ax0 + aw}" y2="{yy:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>'
        )
        parts.append(
            f'<text x="{ax0 - 7}" y="{yy + 3.5:.1f}" text-anchor="end" class="axis">{yt}</text>'
        )

    # Single-packet threshold line (y=1)
    y1 = y_log(1)
    parts.append(
        f'<line x1="{ax0}" y1="{y1:.1f}" x2="{ax0 + aw}" y2="{y1:.1f}" stroke="#059669" stroke-width="1.2"/>'
    )

    # Accurate link-layer / transport-MTU labels (R1-A5)
    mtus = ["128", "256", "512", "1200"]
    mtu_labels = ["128 B\n(802.15.4)", "256 B\n(BLE 5 DLE)", "512 B\n(Constr. UDP)", "1200 B\n(Levis MTU)"]
    cliff_map = {r["algorithm"]: r for r in cliff}

    group_w = aw / len(mtus)
    bar_w = 13.5
    gap = 2.5
    for mi, m in enumerate(mtus):
        gx = ax0 + mi * group_w + (group_w - (len(algs_a) * bar_w + (len(algs_a) - 1) * gap)) / 2
        for ai, alg in enumerate(algs_a):
            fcount = cliff_map[alg]["by_mtu"][m]["fragment_count"]
            bx = gx + ai * (bar_w + gap)
            by = y_log(fcount)
            bh = (ay0 + ah) - by
            if bh < 4:
                bh = 4
                by = ay0 + ah - bh
            parts.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
                f'rx="1.5" fill="{alg_colors[alg]}"/>'
            )
            parts.append(
                f'<text x="{bx + bar_w / 2:.1f}" y="{by - 3.5:.1f}" text-anchor="middle" class="val">{fcount}</text>'
            )
        cx = ax0 + (mi + 0.5) * group_w
        lines = mtu_labels[mi].split("\n")
        parts.append(
            f'<text x="{cx:.1f}" y="{ay0 + ah + 16}" text-anchor="middle" class="axis" font-weight="600">{lines[0]}</text>'
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{ay0 + ah + 29}" text-anchor="middle" class="axis" font-size="9">{lines[1]}</text>'
        )

    parts.append(
        f'<text x="16" y="{ay0 + ah / 2:.1f}" text-anchor="middle" class="axis" '
        f'transform="rotate(-90 16 {ay0 + ah / 2:.1f})">Levis Fragments per Record (log scale)</text>'
    )

    # --- Panel (b): Amortization Sweep (N=50, MTU=1200) ---
    bx0, by0, bw, bh_box = 550, 84, 405, 278
    parts.append(
        f'<text x="{bx0 + bw / 2:.1f}" y="24" text-anchor="middle" class="title">'
        "(b) Chain-Tip Checkpointing Amortization (N = 50, MTU = 1200 B)</text>"
    )
    parts.append(
        f'<rect x="{bx0}" y="{by0}" width="{bw}" height="{bh_box}" fill="#f9fafb" stroke="#d1d5db" stroke-width="1"/>'
    )

    ks = [1, 2, 5, 10, 25, 50]
    y_max_b = 4200.0
    for yt in (0, 500, 1000, 1500, 2000, 2500, 3000, 3500, 4000):
        yy = by0 + bh_box - (yt / y_max_b) * bh_box
        parts.append(
            f'<line x1="{bx0}" y1="{yy:.1f}" x2="{bx0 + bw}" y2="{yy:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>'
        )
        parts.append(
            f'<text x="{bx0 - 7}" y="{yy + 3.5:.1f}" text-anchor="end" class="axis">{yt}</text>'
        )

    # Classical Ed25519 K=1 baseline reference line (519.5 B/rec)
    ed_k1 = next(
        r["batch_levis_mtu1200"]["wire_bytes_per_record"]
        for r in sweep
        if r["algorithm"] == "ed25519" and r["checkpoint_interval_k"] == 1
    )
    y_ed = by0 + bh_box - (ed_k1 / y_max_b) * bh_box
    parts.append(
        f'<line x1="{bx0}" y1="{y_ed:.1f}" x2="{bx0 + bw}" y2="{y_ed:.1f}" '
        'stroke="#2563eb" stroke-width="1.1" stroke-dasharray="5,3" opacity="0.7"/>'
    )
    parts.append(
        f'<text x="{bx0 + 14}" y="{y_ed - 9:.1f}" text-anchor="start" font-size="8.6" fill="#1d4ed8" font-weight="600">'
        f"Ed25519 K=1 ({ed_k1:.1f} B/rec)</text>"
    )

    def x_k(idx: int) -> float:
        return bx0 + 30 + idx * ((bw - 60) / (len(ks) - 1))

    for idx, k in enumerate(ks):
        xx = x_k(idx)
        parts.append(
            f'<line x1="{xx:.1f}" y1="{by0 + bh_box}" x2="{xx:.1f}" y2="{by0 + bh_box + 5}" stroke="#6b7280"/>'
        )
        parts.append(
            f'<text x="{xx:.1f}" y="{by0 + bh_box + 18}" text-anchor="middle" class="axis" font-weight="600">K={k}</text>'
        )

    # Draw Ed25519 first, then HMAC on top with hollow diamond + dashed teal line so both are unmistakable (R1-A9)
    algs_b = ["ed25519", "hmac-sha256", "ml-dsa-44", "ed25519+ml-dsa-44"]
    for alg in algs_b:
        pts: list[tuple[float, float, float, int]] = []
        for idx, k in enumerate(ks):
            row = next(
                r
                for r in sweep
                if r["algorithm"] == alg and r["checkpoint_interval_k"] == k
            )
            val = row["batch_levis_mtu1200"]["wire_bytes_per_record"]
            frags = row["batch_levis_mtu1200"]["fragment_count"]
            xx = x_k(idx)
            yy = by0 + bh_box - (val / y_max_b) * bh_box
            pts.append((xx, yy, val, frags))
        path_d = " ".join(
            f"{'M' if i == 0 else 'L'}{px:.1f},{py:.1f}"
            for i, (px, py, _, _) in enumerate(pts)
        )
        if alg == "ed25519+ml-dsa-44":
            dash = ' stroke-dasharray="4,2"'
        elif alg == "hmac-sha256":
            dash = ' stroke-dasharray="2,2"'
        else:
            dash = ""
        parts.append(
            f'<path d="{path_d}" fill="none" stroke="{alg_colors[alg]}" stroke-width="2.1"{dash}/>'
        )
        for px, py, val, frags in pts:
            if alg == "hmac-sha256":
                # Open diamond marker slightly below line center so Ed25519 circle remains visible too
                parts.append(
                    f'<polygon points="{px:.1f},{py-4.5:.1f} {px+4.5:.1f},{py:.1f} {px:.1f},{py+4.5:.1f} {px-4.5:.1f},{py:.1f}" '
                    f'fill="#ffffff" stroke="{alg_colors[alg]}" stroke-width="1.8"/>'
                )
            elif alg == "ed25519+ml-dsa-44":
                parts.append(
                    f'<rect x="{px - 3.3:.1f}" y="{py - 3.3:.1f}" width="6.6" height="6.6" '
                    f'fill="{alg_colors[alg]}" stroke="#ffffff" stroke-width="0.9"/>'
                )
            else:
                parts.append(
                    f'<circle cx="{px:.1f}" cy="{py:.1f}" r="3.6" fill="{alg_colors[alg]}" stroke="#ffffff" stroke-width="1"/>'
                )
        if alg == "ml-dsa-44":
            px0, py0, v0, f0 = pts[0]
            parts.append(
                f'<text x="{px0 + 16:.1f}" y="{py0 + 14:.1f}" text-anchor="start" font-size="8.8" '
                f'font-weight="700" fill="#b91c1c">{v0:.0f} B ({f0}f)</text>'
            )
            px3, py3, v3, f3 = pts[3]
            parts.append(
                f'<text x="{px3:.1f}" y="{py3 - 10:.1f}" text-anchor="middle" font-size="8.8" '
                f'font-weight="700" fill="#b91c1c">{v3:.0f} B ({f3}f)</text>'
            )
            px5, py5, v5, f5 = pts[5]
            parts.append(
                f'<text x="{px5 - 2:.1f}" y="{py5 - 10:.1f}" text-anchor="end" font-size="8.8" '
                f'font-weight="700" fill="#b91c1c">{v5:.0f} B ({f5}f)</text>'
            )

    # Clear callout noting HMAC & Ed25519 converge near bottom at K=50 (computed dynamically from sweep)
    ed_k50 = next(
        r["batch_levis_mtu1200"]["wire_bytes_per_record"]
        for r in sweep
        if r["algorithm"] == "ed25519" and r["checkpoint_interval_k"] == 50
    )
    hmac_k50 = next(
        r["batch_levis_mtu1200"]["wire_bytes_per_record"]
        for r in sweep
        if r["algorithm"] == "hmac-sha256" and r["checkpoint_interval_k"] == 50
    )
    lo_k50, hi_k50 = min(ed_k50, hmac_k50), max(ed_k50, hmac_k50)
    parts.append(
        f'<text x="{bx0 + bw - 8:.1f}" y="{by0 + bh_box - 7:.1f}" text-anchor="end" font-size="8.4" fill="#0f766e" font-weight="600">'
        f"HMAC-SHA256 &amp; Ed25519: {lo_k50:.0f}&#8211;{hi_k50:.0f} B/r (K=50)</text>"
    )

    parts.append(
        f'<text x="{bx0 + bw / 2:.1f}" y="{by0 + bh_box + 38}" text-anchor="middle" class="axis">'
        "Checkpoint Interval K (records per signature)</text>"
    )
    parts.append(
        f'<text x="503" y="{by0 + bh_box / 2:.1f}" text-anchor="middle" class="axis" '
        f'transform="rotate(-90 503 {by0 + bh_box / 2:.1f})">Levis Wire Bytes per Record</text>'
    )

    # Dedicated top legend strip above Panel (b) matching Panel (a)
    parts.append(
        f'<rect x="{bx0}" y="35" width="{bw}" height="38" rx="4" fill="#f9fafb" stroke="#e5e7eb"/>'
    )
    leg_b = [
        (bx0 + 12, 49, "hmac-sha256", "diamond"),
        (bx0 + 150, 49, "ed25519", "circle"),
        (bx0 + 12, 65, "ml-dsa-44", "circle"),
        (bx0 + 150, 65, "ed25519+ml-dsa-44", "square"),
    ]
    for lx, ly, alg, shape in leg_b:
        dash = ' stroke-dasharray="4,2"' if alg == "ed25519+ml-dsa-44" else (' stroke-dasharray="2,2"' if alg == "hmac-sha256" else "")
        parts.append(f'<line x1="{lx}" y1="{ly - 2}" x2="{lx + 20}" y2="{ly - 2}" stroke="{alg_colors[alg]}" stroke-width="2.1"{dash}/>')
        mx, my = lx + 10, ly - 2
        if shape == "diamond":
            parts.append(f'<polygon points="{mx},{my-4} {mx+4},{my} {mx},{my+4} {mx-4},{my}" fill="#ffffff" stroke="{alg_colors[alg]}" stroke-width="1.6"/>')
        elif shape == "square":
            parts.append(f'<rect x="{mx-3}" y="{my-3}" width="6" height="6" fill="{alg_colors[alg]}"/>')
        else:
            parts.append(f'<circle cx="{mx}" cy="{my}" r="3.2" fill="{alg_colors[alg]}"/>')
        parts.append(f'<text x="{lx + 26}" y="{ly + 1.5}" class="legend">{alg_labels[alg]}</text>')

    parts.append("</svg>")
    _svg_to_pdf(
        "\n".join(parts), IMAGES_DIR / "pqc-fragmentation-amortization.pdf"
    )


def build_latency_and_live_tcp_figure(data: dict[str, Any]) -> None:
    """Two-panel figure: (a) Amortized Build & Verify Latency, (b) Interleaved Live Loopback Levis TCP RTT."""
    sweep = data["experiment_2_fragmentation_and_amortization"]["amortization_sweep"]
    live_section = data["experiment_4_live_levis_tcp"]
    live = (
        live_section["cached_fetch_rows"]
        if isinstance(live_section, dict)
        else live_section
    )

    W, H = 980, 435
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        "<style>",
        'text { font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #1f2937; }',
        ".title { font-size: 13.5px; font-weight: 700; }",
        ".axis { font-size: 10.5px; fill: #4b5563; }",
        ".val { font-size: 8.6px; font-weight: 600; fill: #111827; }",
        ".legend { font-size: 10px; }",
        "</style>",
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
    ]

    # --- Panel (a): Amortized Verification Latency (µs/record, N=50) ---
    ax0, ay0, aw, ah = 62, 52, 385, 300
    parts.append(
        f'<text x="{ax0 + aw / 2:.1f}" y="26" text-anchor="middle" class="title">'
        "(a) Amortized Per-Record Latency vs. Checkpoint Interval K</text>"
    )
    parts.append(
        f'<rect x="{ax0}" y="{ay0}" width="{aw}" height="{ah}" fill="#f9fafb" stroke="#d1d5db" stroke-width="1"/>'
    )

    ks = [1, 2, 5, 10, 25, 50]
    y_max_a = 500.0
    for yt in (0, 50, 100, 150, 200, 250, 300, 350, 400, 450, 500):
        yy = ay0 + ah - (yt / y_max_a) * ah
        parts.append(
            f'<line x1="{ax0}" y1="{yy:.1f}" x2="{ax0 + aw}" y2="{yy:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>'
        )
        parts.append(
            f'<text x="{ax0 - 7}" y="{yy + 3.5:.1f}" text-anchor="end" class="axis">{yt}</text>'
        )

    def x_k(idx: int) -> float:
        return ax0 + 28 + idx * ((aw - 56) / (len(ks) - 1))

    for idx, k in enumerate(ks):
        xx = x_k(idx)
        parts.append(
            f'<text x="{xx:.1f}" y="{ay0 + ah + 18}" text-anchor="middle" class="axis" font-weight="600">K={k}</text>'
        )

    series = [
        ("ml-dsa-44", "build_us_per_record", "#dc2626", "ML-DSA-44 Sign/Build", ""),
        ("ed25519+ml-dsa-44", "build_us_per_record", "#7c3aed", "Hybrid Sign/Build", ' stroke-dasharray="4,2"'),
        ("ml-dsa-44", "verify_us_per_record", "#059669", "ML-DSA-44 Verify", ""),
        ("ed25519", "verify_us_per_record", "#2563eb", "Ed25519 Verify", ' stroke-dasharray="3,2"'),
    ]
    for alg, field, color, _label, dash in series:
        pts = []
        for idx, k in enumerate(ks):
            row = next(
                r for r in sweep if r["algorithm"] == alg and r["checkpoint_interval_k"] == k
            )
            val = row[field]
            pts.append((x_k(idx), ay0 + ah - (val / y_max_a) * ah, val))
        d_str = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y, _) in enumerate(pts))
        parts.append(f'<path d="{d_str}" fill="none" stroke="{color}" stroke-width="2.1"{dash}/>')
        for x, y, _ in pts:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.4" fill="{color}" stroke="#ffffff" stroke-width="1"/>')

    parts.append(
        f'<text x="{ax0 + aw / 2:.1f}" y="{ay0 + ah + 36}" text-anchor="middle" class="axis">'
        "Checkpoint Interval K (records per signature)</text>"
    )
    parts.append(
        f'<text x="16" y="{ay0 + ah / 2:.1f}" text-anchor="middle" class="axis" '
        f'transform="rotate(-90 16 {ay0 + ah / 2:.1f})">Amortized Cost (µs / record, R=30)</text>'
    )

    # Legend (a)
    lx, ly = ax0 + 195, ay0 + 16
    parts.append(
        f'<rect x="{lx - 8}" y="{ly - 12}" width="188" height="72" rx="4" fill="#ffffff" fill-opacity="0.92" stroke="#e5e7eb"/>'
    )
    for idx, (_alg, _f, color, label, dash) in enumerate(series):
        yy = ly + idx * 16
        parts.append(f'<line x1="{lx}" y1="{yy}" x2="{lx + 18}" y2="{yy}" stroke="{color}" stroke-width="2.1"{dash}/>')
        parts.append(f'<text x="{lx + 24}" y="{yy + 3.5}" class="legend">{label}</text>')

    # --- Panel (b): Interleaved Live Loopback Levis TCP Exchange Completion Time (horizontal bars) ---
    bx0, by0, bw, bh_box = 615, 52, 345, 300
    parts.append(
        f'<text x="{bx0 + bw / 2 - 20:.1f}" y="26" text-anchor="middle" class="title">'
        "(b) Interleaved Live Levis TCP Exchange Time (N = 20, 100 iters)</text>"
    )
    parts.append(
        f'<rect x="{bx0}" y="{by0}" width="{bw}" height="{bh_box}" fill="#f9fafb" stroke="#d1d5db" stroke-width="1"/>'
    )

    max_p95 = max(r["p95_rtt_ms"] for r in live)
    max_rtt = float(math.ceil(max_p95 * 1.28))
    if max_rtt < 6.0:
        max_rtt = 6.0
    step = 2.0 if max_rtt > 7.5 else 1.0
    xt = 0.0
    while xt <= max_rtt + 1e-6:
        xx = bx0 + (xt / max_rtt) * bw
        parts.append(
            f'<line x1="{xx:.1f}" y1="{by0}" x2="{xx:.1f}" y2="{by0 + bh_box}" stroke="#e5e7eb" stroke-dasharray="3,3"/>'
        )
        parts.append(
            f'<text x="{xx:.1f}" y="{by0 + bh_box + 16}" text-anchor="middle" class="axis">{xt:.0f}</text>'
        )
        xt += step

    bar_colors = {
        ("hmac-sha256", 1, "none"): "#64748b",
        ("ed25519", 1, "none"): "#2563eb",
        ("ed25519", 10, "none"): "#3b82f6",
        ("ed25519", 10, "aead"): "#1d4ed8",
        ("ml-dsa-44", 1, "none"): "#dc2626",
        ("ml-dsa-44", 10, "none"): "#059669",
        ("ed25519+ml-dsa-44", 1, "none"): "#9333ea",
        ("ed25519+ml-dsa-44", 10, "none"): "#0d9488",
        ("ml-dsa-44", 10, "hmac-json"): "#d97706",
        ("ml-dsa-44", 10, "aead"): "#047857",
        ("ed25519+ml-dsa-44", 10, "hmac-json"): "#b45309",
        ("ed25519+ml-dsa-44", 10, "aead"): "#0f766e",
    }
    short_names = {
        ("hmac-sha256", 1, "none"): "HMAC (K=1)",
        ("ed25519", 1, "none"): "Ed25519 (K=1)",
        ("ed25519", 10, "none"): "Ed25519 (K=10)",
        ("ed25519", 10, "aead"): "Ed25519 (K=10+AEAD)",
        ("ml-dsa-44", 1, "none"): "ML-DSA-44 (K=1)",
        ("ml-dsa-44", 10, "none"): "ML-DSA-44 (K=10)",
        ("ed25519+ml-dsa-44", 1, "none"): "Hybrid (K=1)",
        ("ed25519+ml-dsa-44", 10, "none"): "Hybrid (K=10)",
        ("ml-dsa-44", 10, "hmac-json"): "ML-DSA (K=10+JSON)",
        ("ml-dsa-44", 10, "aead"): "ML-DSA (K=10+AEAD)",
        ("ed25519+ml-dsa-44", 10, "hmac-json"): "Hybrid (K=10+JSON)",
        ("ed25519+ml-dsa-44", 10, "aead"): "Hybrid (K=10+AEAD)",
    }

    row_h = bh_box / len(live)
    for idx, row in enumerate(live):
        hop = row.get("hop_security", "hmac-json" if row["authenticated_channel"] else "none")
        key = (row["algorithm"], row["checkpoint_interval_k"], hop)
        mean_ms = row["mean_rtt_ms"]
        p95_ms = row["p95_rtt_ms"]
        frags = row["response_fragments"]
        cy = by0 + idx * row_h + row_h / 2
        bar_h = row_h * 0.62
        w_bar = (mean_ms / max_rtt) * bw
        x_p95 = bx0 + (p95_ms / max_rtt) * bw
        col = bar_colors.get(key, "#374151")
        parts.append(
            f'<text x="{bx0 - 8}" y="{cy + 3.0:.1f}" text-anchor="end" font-size="8.6" font-weight="600">{short_names[key]}</text>'
        )
        parts.append(
            f'<rect x="{bx0}" y="{cy - bar_h / 2:.1f}" width="{w_bar:.1f}" height="{bar_h:.1f}" rx="2" fill="{col}"/>'
        )
        parts.append(
            f'<line x1="{bx0 + w_bar:.1f}" y1="{cy:.1f}" x2="{x_p95:.1f}" y2="{cy:.1f}" stroke="#111827" stroke-width="1.2"/>'
        )
        parts.append(
            f'<line x1="{x_p95:.1f}" y1="{cy - 3.2:.1f}" x2="{x_p95:.1f}" y2="{cy + 3.2:.1f}" stroke="#111827" stroke-width="1.2"/>'
        )
        parts.append(
            f'<text x="{x_p95 + 4:.1f}" y="{cy + 3.0:.1f}" class="val">{mean_ms:.2f} ms ({frags}f)</text>'
        )

    parts.append(
        f'<text x="{bx0 + bw / 2:.1f}" y="{by0 + bh_box + 36}" text-anchor="middle" class="axis">'
        "Exchange Completion Time (ms, bars = mean, whiskers = p95)</text>"
    )

    parts.append("</svg>")
    _svg_to_pdf("\n".join(parts), IMAGES_DIR / "pqc-latency-and-live-tcp.pdf")


def build_physical_jetson_and_netem_figure(jetson: dict[str, Any]) -> None:
    """Two-panel figure: (a) Physical Jetson Nano Cortex-A57 Pure-Go vs. OpenSSL 3.5.10, (b) tc netem i.i.d. + GE bursty UDP."""
    go_prims = {r["algorithm"]: r for r in jetson["jetson_cortex_a57_microbench"]["primitives"]}
    ossl_prims = {
        r["algorithm"]: r
        for r in jetson.get("jetson_cortex_a57_openssl35_c_microbench", {}).get("primitives", [])
    }
    netem = jetson["cross_host_udp_tc_netem_loss_sweep"]
    twoway = jetson.get("jetson_udp_twoway_and_bursty_loss_sweep", {}).get("sweeps", [])
    ge_by_loss: dict[float, dict[str, Any]] = {}
    for sw in twoway:
        if sw.get("loss_model") == "ge-burst-2way":
            ge_by_loss[float(sw["loss_pct"])] = {r["profile_id"]: r for r in sw["udp_results"]}

    W, H = 980, 445
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        "<style>",
        'text { font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #1f2937; }',
        ".title { font-size: 12.8px; font-weight: 700; }",
        ".axis { font-size: 10.2px; fill: #4b5563; }",
        ".val { font-size: 8.1px; font-weight: 600; fill: #111827; }",
        ".legend { font-size: 9.5px; }",
        "</style>",
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
    ]

    # --- Panel (a): Physical Jetson Nano B01 Pure-Go (circl) vs. OpenSSL 3.5.10 C/ASM (log scale 100..10000 us) ---
    ax0, ay0, aw, ah = 66, 84, 405, 278
    parts.append(
        f'<text x="{ax0 + aw / 2:.1f}" y="24" text-anchor="middle" class="title">'
        "(a) Physical Jetson Nano (Cortex-A57): Pure-Go vs. OpenSSL 3.5</text>"
    )
    # Dedicated legend strip above Panel (a)
    parts.append(
        f'<rect x="{ax0}" y="35" width="{aw}" height="38" rx="4" fill="#f9fafb" stroke="#e5e7eb"/>'
    )
    leg_a = [
        (ax0 + 12, 49, "#dc2626", "Pure-Go Sign"),
        (ax0 + 195, 49, "#991b1b", "OpenSSL 3.5 Sign"),
        (ax0 + 12, 65, "#059669", "Pure-Go Verify"),
        (ax0 + 195, 65, "#0f766e", "OpenSSL 3.5 Verify"),
    ]
    for lx, ly, col, lbl in leg_a:
        parts.append(f'<rect x="{lx}" y="{ly - 8}" width="10" height="10" rx="1.5" fill="{col}"/>')
        parts.append(f'<text x="{lx + 15}" y="{ly + 1}" class="legend">{lbl}</text>')

    parts.append(
        f'<rect x="{ax0}" y="{ay0}" width="{aw}" height="{ah}" fill="#f9fafb" stroke="#d1d5db" stroke-width="1"/>'
    )

    min_log, max_log = math.log10(80.0), math.log10(11000.0)

    def y_log_a(v: float) -> float:
        return ay0 + ah - ((math.log10(max(80.0, v)) - min_log) / (max_log - min_log)) * ah

    for yt in (100, 250, 500, 1000, 2500, 5000, 10000):
        yy = y_log_a(yt)
        parts.append(
            f'<line x1="{ax0}" y1="{yy:.1f}" x2="{ax0 + aw}" y2="{yy:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>'
        )
        parts.append(
            f'<text x="{ax0 - 7}" y="{yy + 3.5:.1f}" text-anchor="end" class="axis">{yt}</text>'
        )

    algs_a = [
        ("ed25519", "Ed25519"),
        ("ml-dsa-44", "ML-DSA-44"),
        ("ml-dsa-65", "ML-DSA-65"),
        ("ml-dsa-87", "ML-DSA-87"),
    ]
    group_w = aw / len(algs_a)
    bar_w = 18.0
    gap = 3.0
    for idx, (alg, label) in enumerate(algs_a):
        gx = ax0 + idx * group_w + (group_w - (4 * bar_w + 3 * gap)) / 2
        vals = [
            (go_prims[alg]["sign"]["mean_us"], "#dc2626"),
            (ossl_prims[alg]["sign"]["mean_us"], "#991b1b"),
            (go_prims[alg]["verify"]["mean_us"], "#059669"),
            (ossl_prims[alg]["verify"]["mean_us"], "#0f766e"),
        ]
        for bi, (val, col) in enumerate(vals):
            bx = gx + bi * (bar_w + gap)
            by = y_log_a(val)
            bh = (ay0 + ah) - by
            parts.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="1.5" fill="{col}"/>'
            )
            lbl_v = f"{val/1000:.1f}k" if val >= 1000 else f"{val:.0f}"
            parts.append(
                f'<text x="{bx + bar_w / 2:.1f}" y="{by - 3.5:.1f}" text-anchor="middle" class="val">{lbl_v}</text>'
            )
        cx = ax0 + (idx + 0.5) * group_w
        parts.append(
            f'<text x="{cx:.1f}" y="{ay0 + ah + 17}" text-anchor="middle" class="axis" font-weight="600">{label}</text>'
        )

    parts.append(
        f'<text x="{ax0 + aw / 2:.1f}" y="{ay0 + ah + 38}" text-anchor="middle" class="axis">'
        "Library-dependent verify order; signing 7.4×–22.6× slower for ML-DSA-44</text>"
    )
    parts.append(
        f'<text x="16" y="{ay0 + ah / 2:.1f}" text-anchor="middle" class="axis" '
        f'transform="rotate(-90 16 {ay0 + ah / 2:.1f})">Mean Execution Latency (µs, log scale)</text>'
    )

    # --- Panel (b): Real tc netem i.i.d. + Two-Way Gilbert-Elliott Bursty UDP Delivery (N=20) ---
    bx0, by0, bw, bh_box = 550, 84, 405, 278
    parts.append(
        f'<text x="{bx0 + bw / 2:.1f}" y="24" text-anchor="middle" class="title">'
        "(b) UDP Lossy-Link Delivery: tc netem i.i.d. vs. GE Bursty (N = 20)</text>"
    )
    parts.append(
        f'<rect x="{bx0}" y="{by0}" width="{bw}" height="{bh_box}" fill="#f9fafb" stroke="#d1d5db" stroke-width="1"/>'
    )

    for yt in (0, 20, 40, 60, 80, 100):
        yy = by0 + bh_box - (yt / 100.0) * bh_box
        parts.append(
            f'<line x1="{bx0}" y1="{yy:.1f}" x2="{bx0 + bw}" y2="{yy:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>'
        )
        parts.append(
            f'<text x="{bx0 - 7}" y="{yy + 3.5:.1f}" text-anchor="end" class="axis">{yt}%</text>'
        )

    losses = [0.0, 1.0, 5.0, 10.0]

    def x_loss(loss_val: float) -> float:
        return bx0 + 28 + (loss_val / 10.0) * (bw - 56)

    for lv in losses:
        xx = x_loss(lv)
        parts.append(
            f'<line x1="{xx:.1f}" y1="{by0 + bh_box}" x2="{xx:.1f}" y2="{by0 + bh_box + 5}" stroke="#6b7280"/>'
        )
        parts.append(
            f'<text x="{xx:.1f}" y="{by0 + bh_box + 17}" text-anchor="middle" class="axis" font-weight="600">{lv:.0f}%</text>'
        )

    by_loss = {lvl["loss_pct"]: {r["profile_id"]: r for r in lvl["udp_results"]} for lvl in netem}
    f_ed10 = by_loss[0.0]["ed25519_k10"]["fragments"]
    f_ml10 = by_loss[0.0]["mldsa44_k10"]["fragments"]
    f_hy10 = by_loss[0.0]["hybrid_k10"]["fragments"]
    f_ml1 = by_loss[0.0]["mldsa44_k1"]["fragments"]
    prof_specs = [
        ("ed25519_k10", "#2563eb", f"Ed25519 K=10 ({f_ed10}f)"),
        ("mldsa44_k10", "#059669", f"ML-DSA-44 K=10 ({f_ml10}f)"),
        ("hybrid_k10", "#7c3aed", f"Hybrid K=10 ({f_hy10}f)"),
        ("mldsa44_k1", "#dc2626", f"ML-DSA-44 K=1 ({f_ml1}f)"),
    ]

    for pid, col, _label in prof_specs:
        # Theoretical dashed curve (1 - p)^F
        f_cnt = by_loss[0.0][pid]["fragments"]
        theo_pts = []
        for step in range(0, 41):
            lp = step * 0.25
            tv = ((1.0 - lp / 100.0) ** f_cnt) * 100.0
            theo_pts.append((x_loss(lp), by0 + bh_box - (tv / 100.0) * bh_box))
        td = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(theo_pts))
        parts.append(f'<path d="{td}" fill="none" stroke="{col}" stroke-width="1.2" stroke-dasharray="4,3" opacity="0.55"/>')

        # Empirical tc netem i.i.d. solid curve + circles
        emp_pts = []
        for lv in losses:
            ev = by_loss[lv][pid]["single_shot_success_pct"]
            emp_pts.append((x_loss(lv), by0 + bh_box - (ev / 100.0) * bh_box, ev))
        ed = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y, _) in enumerate(emp_pts))
        parts.append(f'<path d="{ed}" fill="none" stroke="{col}" stroke-width="2.1"/>')
        for x, y, _ in emp_pts:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.4" fill="{col}" stroke="#ffffff" stroke-width="1"/>')

        # Overlay hollow diamond markers for 2-way Gilbert-Elliott bursty loss (5% and 10%) for key curves
        if pid in ("mldsa44_k10", "mldsa44_k1") and ge_by_loss:
            for lv in (5.0, 10.0):
                if lv in ge_by_loss:
                    gv = ge_by_loss[lv][pid]["single_shot_success_pct"]
                    gx = x_loss(lv)
                    gy = by0 + bh_box - (gv / 100.0) * bh_box
                    parts.append(
                        f'<polygon points="{gx:.1f},{gy-5.2:.1f} {gx+5.2:.1f},{gy:.1f} {gx:.1f},{gy+5.2:.1f} {gx-5.2:.1f},{gy:.1f}" '
                        f'fill="#ffffff" stroke="{col}" stroke-width="2.0"/>'
                    )

    # Crisp non-overlapping endpoint annotations at 10%
    p_k1 = by_loss[10.0]["mldsa44_k1"]["single_shot_success_pct"]
    p_k10 = by_loss[10.0]["mldsa44_k10"]["single_shot_success_pct"]
    yk1 = by0 + bh_box - (p_k1 / 100.0) * bh_box - 10
    yk10 = by0 + bh_box - (p_k10 / 100.0) * bh_box + 17
    parts.append(
        f'<text x="{x_loss(10.0) - 10:.1f}" y="{yk1 - 12:.1f}" text-anchor="end" font-size="8.4" font-weight="700" fill="#b91c1c">'
        f"i.i.d. K=1: {p_k1:.0f}% (GE: 7%)</text>"
    )
    parts.append(
        f'<text x="{x_loss(10.0) - 8:.1f}" y="{yk10:.1f}" text-anchor="end" font-size="8.4" font-weight="700" fill="#047857">'
        f"i.i.d. K=10: {p_k10:.0f}%</text>"
    )
    if 10.0 in ge_by_loss:
        g_k10 = ge_by_loss[10.0]["mldsa44_k10"]["single_shot_success_pct"]
        yg10 = by0 + bh_box - (g_k10 / 100.0) * bh_box - 8
        parts.append(
            f'<text x="{x_loss(10.0) - 6:.1f}" y="{yg10:.1f}" text-anchor="end" font-size="8.4" font-weight="700" fill="#047857">'
            f"GE bursty K=10: {g_k10:.0f}%</text>"
        )

    parts.append(
        f'<text x="{bx0 + bw / 2:.1f}" y="{by0 + bh_box + 38}" text-anchor="middle" class="axis">'
        "Packet Loss Rate (solid = tc netem i.i.d., dashed = (1-p)^F, ◇ = 2-way GE burst=3)</text>"
    )
    parts.append(
        f'<text x="503" y="{by0 + bh_box / 2:.1f}" text-anchor="middle" class="axis" '
        f'transform="rotate(-90 503 {by0 + bh_box / 2:.1f})">Single-Shot Batch Delivery (%)</text>'
    )

    # Dedicated top legend strip above Panel (b)
    parts.append(
        f'<rect x="{bx0}" y="35" width="{bw}" height="38" rx="4" fill="#f9fafb" stroke="#e5e7eb"/>'
    )
    leg_b = [
        (bx0 + 10, 49, "#2563eb", f"Ed25519 K=10 ({f_ed10}f)"),
        (bx0 + 195, 49, "#059669", f"ML-DSA-44 K=10 ({f_ml10}f)"),
        (bx0 + 10, 65, "#7c3aed", f"Hybrid K=10 ({f_hy10}f)"),
        (bx0 + 195, 65, "#dc2626", f"ML-DSA-44 K=1 ({f_ml1}f)"),
    ]
    for lx, ly, col, lbl in leg_b:
        parts.append(f'<line x1="{lx}" y1="{ly - 2}" x2="{lx + 18}" y2="{ly - 2}" stroke="{col}" stroke-width="2.1"/>')
        parts.append(f'<circle cx="{lx + 9}" cy="{ly - 2}" r="3" fill="{col}"/>')
        parts.append(f'<text x="{lx + 24}" y="{ly + 1.5}" class="legend">{lbl}</text>')

    parts.append("</svg>")
    _svg_to_pdf("\n".join(parts), IMAGES_DIR / "pqc-jetson-hardware-netem.pdf")


def main() -> int:
    data = json.loads(EVAL_PATH.read_text(encoding="utf-8"))
    build_architecture_diagram()
    build_protocol_flow_diagram()
    build_fragmentation_and_amortization_figure(data)
    build_latency_and_live_tcp_figure(data)
    outputs = [
        "pqc-integrity-architecture.pdf",
        "pqc-levis-protocol-flow.pdf",
        "pqc-fragmentation-amortization.pdf",
        "pqc-latency-and-live-tcp.pdf",
    ]
    if JETSON_PATH.exists():
        jetson = json.loads(JETSON_PATH.read_text(encoding="utf-8"))
        build_physical_jetson_and_netem_figure(jetson)
        outputs.append("pqc-jetson-hardware-netem.pdf")
    print(f"Generated {len(outputs)} publication PDF figures in paper/images/:")
    for name in outputs:
        p = IMAGES_DIR / name
        print(f"  - {p.relative_to(ROOT)} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
Build the paper-ready merged data, LaTeX tables and figures from results_v3/ and sizes.

Run from anywhere:  python analysis/make_paper_outputs.py

Inputs : results_v3/{pi4,pi-zero-2w}{,_classical}{,_raw}.csv, sizes.csv
Outputs: results_v3/paper_results.csv            merged long table (timing + sizes)
         paper/tables/*.tex                      booktabs LaTeX tables
         paper/figures/*.{pdf,png}               figures (Okabe-Ito colour-blind-safe palette)
"""
import csv
import math
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results_v3"
TAB = ROOT / "paper" / "tables"
FIG = ROOT / "paper" / "figures"
TAB.mkdir(parents=True, exist_ok=True)
FIG.mkdir(parents=True, exist_ok=True)

DEVICES = [("pi4", "pi4", "Raspberry Pi 4"), ("pi0", "pi-zero-2w", "Pi Zero 2 W")]
DEV_COLOR = {"pi4": "#0072B2", "pi0": "#D55E00"}

# display name, family, class, security label
ALGS = [
    ("ML-KEM-512", "ML-KEM", "PQC", "L1"), ("ML-KEM-768", "ML-KEM", "PQC", "L3"), ("ML-KEM-1024", "ML-KEM", "PQC", "L5"),
    ("ML-DSA-44", "ML-DSA", "PQC", "L2"), ("ML-DSA-65", "ML-DSA", "PQC", "L3"), ("ML-DSA-87", "ML-DSA", "PQC", "L5"),
    ("Falcon-512", "FN-DSA", "PQC", "L1"), ("Falcon-1024", "FN-DSA", "PQC", "L5"),
    ("SLH_DSA_PURE_SHA2_128S", "SLH-DSA", "PQC", "L1"), ("SLH_DSA_PURE_SHA2_128F", "SLH-DSA", "PQC", "L1"),
    ("SLH_DSA_PURE_SHA2_192S", "SLH-DSA", "PQC", "L3"), ("SLH_DSA_PURE_SHA2_256S", "SLH-DSA", "PQC", "L5"),
    ("RSA-2048", "RSA", "Classical", "112-bit"), ("RSA-3072", "RSA", "Classical", "128-bit"),
    ("ECDSA-P256", "ECDSA", "Classical", "128-bit"), ("ECDSA-P384", "ECDSA", "Classical", "192-bit"),
    ("Ed25519", "EdDSA", "Classical", "128-bit"),
    ("ECDH-P256", "ECDH", "Classical", "128-bit"), ("ECDH-P384", "ECDH", "Classical", "192-bit"),
    ("X25519", "ECDH", "Classical", "128-bit"),
]
META = {a[0]: a for a in ALGS}
SHORT = lambda n: n.replace("SLH_DSA_PURE_SHA2_", "SLH-DSA-").replace("128S", "128s").replace("128F", "128f") \
    .replace("192S", "192s").replace("256S", "256s")
KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256", "ECDH-P384", "X25519", "RSA-2048", "RSA-3072"]
SIGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "Falcon-1024",
        "SLH_DSA_PURE_SHA2_128S", "SLH_DSA_PURE_SHA2_128F", "SLH_DSA_PURE_SHA2_192S", "SLH_DSA_PURE_SHA2_256S",
        "RSA-2048", "RSA-3072", "ECDSA-P256", "ECDSA-P384", "Ed25519"]
FAM_COLOR = {"ML-KEM": "#0072B2", "ML-DSA": "#0072B2", "FN-DSA": "#009E73", "SLH-DSA": "#E69F00",
             "RSA": "#999999", "ECDSA": "#999999", "EdDSA": "#999999", "ECDH": "#999999"}

plt.rcParams.update({
    "font.size": 8, "axes.titlesize": 9, "axes.labelsize": 8, "legend.fontsize": 7.5,
    "xtick.labelsize": 7.5, "ytick.labelsize": 7.5, "axes.spines.top": False, "axes.spines.right": False,
    "figure.dpi": 150, "savefig.bbox": "tight", "pdf.fonttype": 42,
})


# ------------------------------------------------------------------ load
def load():
    timing = {}   # (dev, alg, op) -> dict of floats (us)
    for dev, f, _ in DEVICES:
        for suf in ("", "_classical"):
            for r in csv.DictReader(open(RES / f"{f}{suf}.csv")):
                if r["metric"] != "time_us":
                    continue
                d = {k: float(r[k]) for k in ("value", "mean", "sd", "min", "max", "p5", "p95", "ci95_lo", "ci95_hi")}
                d["n"] = int(r["n_trials"])
                timing[(dev, r["parameter_set"], r["operation"])] = d
    sizes = defaultdict(dict)  # alg -> item -> bytes
    for r in csv.DictReader(open(ROOT / "sizes.csv")):
        sizes[r["parameter_set"]][r["item"]] = int(r["value"])
    for dev, f, _ in DEVICES[:1]:   # classical sizes are device-independent; take them from pi4
        for r in csv.DictReader(open(RES / f"{f}_classical.csv")):
            if r["metric"] == "size_bytes":
                sizes[r["parameter_set"]][r["operation"]] = int(float(r["value"]))
    raw = defaultdict(list)
    for dev, f, _ in DEVICES:
        for suf in ("", "_classical"):
            for r in csv.DictReader(open(RES / f"{f}{suf}_raw.csv")):
                raw[(dev, r["parameter_set"], r["operation"])].append(float(r["time_us"]))
    return timing, sizes, raw


timing, sizes, raw = load()


def T(dev, alg, op, key="value"):
    return timing[(dev, alg, op)][key]


def fmt_ms(us):
    ms = us / 1000.0
    if ms >= 1000:
        return f"{ms:,.0f}".replace(",", "{,}")
    if ms >= 100:
        return f"{ms:.0f}"
    if ms >= 10:
        return f"{ms:.1f}"
    if ms >= 1:
        return f"{ms:.2f}"
    if ms >= 0.1:
        return f"{ms:.3f}"
    return f"{ms:.3f}"


def tex(s):
    return s.replace("_", r"\_")


def write_tex(name, caption, label, colspec, header, rows, note=None):
    lines = [r"\begin{table}[t]", r"\centering", r"\small", rf"\caption{{{caption}}}", rf"\label{{{label}}}",
             rf"\begin{{tabular}}{{{colspec}}}", r"\toprule", header + r" \\", r"\midrule"]
    for r in rows:
        lines.append(r if r == r"\midrule" else r + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    if note:
        lines += [r"\par\smallskip{\footnotesize " + note + "}"]
    lines += [r"\end{table}"]
    (TAB / f"{name}.tex").write_text("\n".join(lines) + "\n")


def save(fig, name):
    for ext, kw in (("png", {"dpi": 300}), ("pdf", {})):
        try:
            fig.savefig(FIG / f"{name}.{ext}", **kw)
        except PermissionError:
            print(f"WARNING: {name}.{ext} is locked (open in another program?) - skipped")
    plt.close(fig)


# ------------------------------------------------------------------ merged CSV
with open(RES / "paper_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["device", "class", "family", "algorithm", "security", "operation", "median_us", "ci95_lo_us",
                "ci95_hi_us", "p5_us", "p95_us", "mean_us", "sd_us", "min_us", "max_us", "n_trials"])
    for (dev, alg, op), d in sorted(timing.items()):
        m = META[alg]
        w.writerow([dev, m[2], m[1], SHORT(alg), m[3], op] + [f"{d[k]:.2f}" for k in
                   ("value", "ci95_lo", "ci95_hi", "p5", "p95", "mean", "sd", "min", "max")] + [d["n"]])
    for alg, items in sizes.items():
        m = META[alg]
        for item, b in items.items():
            w.writerow(["any", m[2], m[1], SHORT(alg), m[3], item + "_bytes", b] + [""] * 8 + [1])

# ------------------------------------------------------------------ tables
# Table: sizes
rows = []
order_sizes = [a for a in KEMS + SIGS if a in sizes]
seen = set()
for alg in KEMS + SIGS:
    if alg in seen or alg not in sizes:
        continue
    seen.add(alg)
    s = sizes[alg]
    m = META[alg]
    ct = s.get("ciphertext", s.get("signature", ""))
    kind = "KEM/key exch." if "ciphertext" in s else "Signature"
    rows.append(f"{tex(SHORT(alg))} & {m[2]} & {m[3]} & {s['public_key']:,} & {s['secret_key']:,} & {ct:,}".replace(",", "{,}"))
write_tex("tab_sizes", "Key and ciphertext/signature sizes in bytes (device independent). "
          "For key exchange the last column is the ciphertext (ECDH: the sender's ephemeral public key); for signatures it is the signature.",
          "tab:sizes", "llrrrr",
          r"Algorithm & Class & Security & Public key & Secret key & Ct./Sig.", rows,
          "Security: NIST PQC levels L1--L5 for PQC; classical strength in bits. "
          "Falcon signatures are variable length (maximum observed shown); ECDSA DER signatures likewise. "
          "RSA keys are DER-encoded.")


def timing_table(name, caption, label, algs, ops, op_labels):
    rows = []
    for alg in algs:
        cells = [tex(SHORT(alg))]
        for dev, _, _ in DEVICES:
            for op in ops:
                cells.append(fmt_ms(T(dev, alg, op)))
        rows.append(" & ".join(cells))
        if alg == [a for a in algs if META[a][2] == "PQC"][-1] and any(META[a][2] == "Classical" for a in algs):
            rows.append(r"\midrule")
    ncol = len(ops)
    head1 = (rf"\multirow{{2}}{{*}}{{Algorithm}} & \multicolumn{{{ncol}}}{{c}}{{Raspberry Pi 4 (1.8\,GHz)}} & "
             rf"\multicolumn{{{ncol}}}{{c}}{{Pi Zero 2 W (1.0\,GHz)}} \\ "
             rf"\cmidrule(lr){{2-{1 + ncol}}} \cmidrule(lr){{{2 + ncol}-{1 + 2 * ncol}}} ")
    head2 = " & ".join([""] + op_labels * 2)
    # the first row ends with its own \\; write_tex appends one to header, so strip it
    write_tex(name, caption, label, "l" + "r" * (2 * ncol), head1 + head2, rows,
              "Median over up to 1000 trials (fewer for operations capped at 60\\,s, see text); "
              "full statistics (95\\% CI of the median, p5/p95, raw samples) are in the supplementary data.")


timing_table("tab_kem_time", "Key-encapsulation / key-exchange latency in milliseconds. "
             "ECDH ``encaps'' includes generating the ephemeral key; RSA uses OAEP key transport.",
             "tab:kem-time", KEMS, ["keygen", "encaps", "decaps"], ["KeyGen", "Encaps", "Decaps"])
timing_table("tab_sig_time", "Digital-signature latency in milliseconds (130-byte message; RSA uses PSS with SHA-256).",
             "tab:sig-time", SIGS, ["keygen", "sign", "verify"], ["KeyGen", "Sign", "Verify"])

# slowdown table
fam_ratios = defaultdict(list)
for (dev, alg, op), d in timing.items():
    if dev == "pi0":
        fam_ratios[META[alg][1]].append(d["value"] / timing[("pi4", alg, op)]["value"])
rows = []
for fam in ["ML-KEM", "ML-DSA", "FN-DSA", "SLH-DSA", "ECDH", "ECDSA", "EdDSA", "RSA"]:
    r = fam_ratios[fam]
    rows.append(f"{fam} & {len(r)} & {min(r):.2f} & {np.mean(r):.2f} & {max(r):.2f}")
write_tex("tab_slowdown", "Pi Zero 2 W slowdown relative to Raspberry Pi 4 (ratio of median latencies over all operations of a family). "
          "The clock-speed ratio is 1.8.", "tab:slowdown", "lrrrr", "Family & Ops & Min & Mean & Max", rows)

# ------------------------------------------------------------------ figures
def barh_panels(name, title_ops, algs, ops, op_titles, figsize):
    fig, axes = plt.subplots(1, len(ops), figsize=figsize, sharey=True)
    y = np.arange(len(algs))
    h = 0.38
    for ax, op, ttl in zip(axes, ops, op_titles):
        for i, (dev, _, label) in enumerate(DEVICES):
            vals = np.array([T(dev, a, op) / 1000.0 for a in algs])
            lo = np.array([T(dev, a, op, "ci95_lo") / 1000.0 for a in algs])
            hi = np.array([T(dev, a, op, "ci95_hi") / 1000.0 for a in algs])
            p5 = np.array([T(dev, a, op, "p5") / 1000.0 for a in algs])
            p95 = np.array([T(dev, a, op, "p95") / 1000.0 for a in algs])
            ax.barh(y + (i - 0.5) * h, vals, h, color=DEV_COLOR[dev], label=label,
                    hatch="" if dev == "pi4" else "///", edgecolor="white", linewidth=0.3)
            ax.errorbar(vals, y + (i - 0.5) * h, xerr=[np.maximum(vals - p5, 0), np.maximum(p95 - vals, 0)],
                        fmt="none", ecolor="black", elinewidth=0.5, capsize=1)
        ax.set_xscale("log")
        ax.set_title(ttl)
        ax.set_xlabel("time (ms)")
        ax.grid(axis="x", alpha=0.25, linewidth=0.4)
        ax.set_axisbelow(True)
    axes[0].set_yticks(y)
    axes[0].set_yticklabels([SHORT(a) for a in algs])
    axes[0].invert_yaxis()
    # separate PQC from classical
    npqc = sum(1 for a in algs if META[a][2] == "PQC")
    for ax in axes:
        ax.axhline(npqc - 0.5, color="black", linewidth=0.5, linestyle=":")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.04))
    fig.text(0.5, -0.1, "bars: median; whiskers: 5th-95th percentile (log scale)", ha="center", fontsize=7)
    fig.tight_layout(w_pad=1.2)
    save(fig, name)


barh_panels("fig_kem_time", None, KEMS, ["keygen", "encaps", "decaps"], ["Key generation", "Encapsulation", "Decapsulation"], (7.0, 2.8))
barh_panels("fig_sig_time", None, SIGS, ["keygen", "sign", "verify"], ["Key generation", "Sign", "Verify"], (7.0, 4.2))

# size vs time trade-off
LABEL_POS = {  # (dx, dy, ha) in points, to keep labels from colliding
    "Ed25519": (0, 5, "center"),
    "SLH-192s": (-3, 3, "right"), "ECDSA-P256": (3, -8, "left"), "ML-DSA-65": (3, -8, "left"),
    "ML-DSA-44": (-3, -8, "right"), "Falcon-512": (-3, 3, "right"), "RSA-3072": (-3, 3, "right"),
    "ECDH-P256": (3, -8, "left"), "ML-KEM-512": (-3, -8, "right"), "ML-KEM-768": (-3, 3, "right"),
}


def tradeoff(name, algs, size_fn, time_ops, xlabel, title, legend_loc="upper left"):
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 3.0), sharey=False)
    for ax, (dev, _, label) in zip(axes, DEVICES):
        for a in algs:
            x = size_fn(sizes[a])
            yv = sum(T(dev, a, op) for op in time_ops) / 1000.0
            fam = META[a][1]
            ax.scatter(x, yv, s=28, color=FAM_COLOR[fam], marker="o" if META[a][2] == "PQC" else "s",
                       edgecolor="black", linewidth=0.4, zorder=3)
            lab = SHORT(a).replace("SLH-DSA-", "SLH-")
            dx, dy, ha = LABEL_POS.get(lab, (3, 3, "left"))
            ax.annotate(lab, (x, yv), fontsize=5.5, xytext=(dx, dy), textcoords="offset points", ha=ha)
        ax.set_xscale("log"); ax.set_yscale("log")
        ax.set_xlabel(xlabel); ax.set_ylabel(f"{'+'.join(time_ops)} time (ms)")
        ax.set_title(label); ax.grid(alpha=0.25, linewidth=0.4)
        ax.margins(x=0.12, y=0.12)
    fig.tight_layout(w_pad=2.0)
    present = {META[a][1] for a in algs}
    entries = [("/".join(f for f in ("ML-KEM", "ML-DSA") if f in present), "#0072B2", {"ML-KEM", "ML-DSA"}), ("Falcon (FN-DSA)", "#009E73", {"FN-DSA"}),
               ("SLH-DSA", "#E69F00", {"SLH-DSA"}),
               ("Classical", "#999999", {"RSA", "ECDSA", "EdDSA", "ECDH"})]
    handles = [plt.Line2D([], [], marker="o", ls="", color=c, markeredgecolor="black", label=f)
               for f, c, fams in entries if fams & present]
    axes[0].legend(handles=handles, loc=legend_loc, frameon=False, fontsize=6.5)
    fig.suptitle(title, fontsize=9, y=1.02)
    save(fig, name)


tradeoff("fig_tradeoff_sig", [a for a in SIGS if a in sizes],
         lambda s: s["public_key"] + s["signature"], ["sign", "verify"],
         "public key + signature (bytes)", "Signature trade-off: bytes on the wire vs. compute")
tradeoff("fig_tradeoff_kem", [a for a in KEMS if a in sizes],
         lambda s: s["public_key"] + s["ciphertext"], ["encaps", "decaps"],
         "public key + ciphertext (bytes)", "Key-exchange trade-off: bytes on the wire vs. compute",
         legend_loc="lower left")

# slowdown per algorithm
fig, ax = plt.subplots(figsize=(7.0, 2.6))
algs = [a for a in KEMS + SIGS if a not in ("RSA-2048", "RSA-3072") or True]
algs = list(dict.fromkeys(KEMS + SIGS))
xs = np.arange(len(algs))
ratios = []
for a in algs:
    ops = [op for (d, al, op) in timing if d == "pi0" and al == a]
    rs = [T("pi0", a, op) / T("pi4", a, op) for op in ops]
    ratios.append((np.mean(rs), min(rs), max(rs)))
ax.bar(xs, [r[0] for r in ratios], color=[FAM_COLOR[META[a][1]] for a in algs], edgecolor="black", linewidth=0.3)
ax.errorbar(xs, [r[0] for r in ratios], yerr=[[r[0] - r[1] for r in ratios], [r[2] - r[0] for r in ratios]],
            fmt="none", ecolor="black", elinewidth=0.6, capsize=1.5)
ax.axhline(1.8, color="black", linestyle="--", linewidth=0.7, label="clock-speed ratio (1.8 GHz / 1.0 GHz)")
from matplotlib.patches import Patch
ax.legend(handles=[plt.Line2D([], [], color="black", ls="--", lw=0.7, label="clock-speed ratio (1.8 GHz / 1.0 GHz)"),
                   Patch(color="#0072B2", label="ML-KEM / ML-DSA"), Patch(color="#009E73", label="Falcon"),
                   Patch(color="#E69F00", label="SLH-DSA"), Patch(color="#999999", label="classical")],
          loc="upper left", ncol=3, frameon=False, fontsize=6.5)
ax.set_xticks(xs); ax.set_xticklabels([SHORT(a) for a in algs], rotation=60, ha="right")
ax.set_ylabel("Pi Zero 2 W / Pi 4 time")
ax.set_title("bar: mean ratio over the algorithm's operations; whiskers: min-max over operations", fontsize=7)
ax.set_ylim(0, 4.0)
ax.grid(axis="y", alpha=0.25, linewidth=0.4); ax.set_axisbelow(True)
save(fig, "fig_slowdown")

# distributions for heavy-tailed operations (normalised to median)
cases = [("ML-DSA-65", "sign", "ML-DSA-65 sign"), ("Falcon-512", "keygen", "Falcon-512 keygen"),
         ("RSA-2048", "keygen", "RSA-2048 keygen"), ("ML-KEM-768", "encaps", "ML-KEM-768 encaps")]
fig, axes = plt.subplots(1, len(cases), figsize=(7.0, 2.0), sharey=False)
for ax, (a, op, ttl) in zip(axes, cases):
    for dev, _, label in DEVICES:
        v = np.array(raw[(dev, a, op)])
        v = v / np.median(v)
        ax.hist(v, bins=np.linspace(0, min(4.0, v.max()), 50), alpha=0.55, color=DEV_COLOR[dev], label=label,
                density=True)
    ax.set_title(ttl, fontsize=7.5); ax.set_xlabel("time / median")
    ax.set_yticks([])
axes[0].legend(frameon=False, fontsize=6)
fig.tight_layout(w_pad=1.0)
fig.text(0.5, -0.04, "per-trial time normalised to each device's median; x-axis cut at 4x the median "
         "(see raw samples for the full tail); y-axis: relative frequency", ha="center", fontsize=6.5)
save(fig, "fig_distributions")

print("tables:", sorted(p.name for p in TAB.glob("*.tex")))
print("figures:", sorted(p.name for p in FIG.glob("*.png")))

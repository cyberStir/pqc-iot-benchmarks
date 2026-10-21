#!/usr/bin/env python3
"""
Cross-device comparison: Raspberry Pi 4, Pi Zero 2 W, ESP32-S3, STM32F446RE (Nucleo) and Raspberry Pi Pico WH.

Run from anywhere:  python analysis/make_cross_device_outputs.py
(run make_paper_outputs.py, make_esp32_outputs.py, make_pico_outputs.py and make_stm32_outputs.py first)

Inputs : results_v3/paper_results.csv                   Pi 4 / Pi Zero 2 W (liboqs + OpenSSL)
         results_mcu/{esp32s3,pico,stm32}_results.csv   MCUs (PQClean portable C + mbedTLS)
         results_mcu/*_footprint.csv
Outputs: results_all/all_devices_results.csv            every row from every device (long format)
         paper/tables/tab_x_{kem_time,sig_time,cycles,memory,slowdown}.tex
         paper/figures/fig_x_{kem_time,sig_time}.{pdf,png}
No energy data is used (the USB meter could not be validated).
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
RES3 = ROOT / "results_v3"
MCU = ROOT / "results_mcu"
OUT = ROOT / "results_all"
TAB = ROOT / "paper" / "tables"
FIG = ROOT / "paper" / "figures"
for d in (OUT, TAB, FIG):
    d.mkdir(parents=True, exist_ok=True)

# key, label, clock MHz, colour, hatch, implementation note
DEVICES = [
    ("pi4", "Pi 4", 1800, "#0072B2", "", "liboqs 0.16 / OpenSSL 3.5"),
    ("pi0", "Pi Zero 2 W", 1000, "#D55E00", "///", "liboqs 0.16 / OpenSSL 3.5"),
    ("esp32-s3", "ESP32-S3", 240, "#009E73", "\\\\\\", "PQClean C / mbedTLS 4.1 (PSA)"),
    ("stm32-f446re", "STM32F446", 180, "#CC79A7", "xxx", "PQClean C / mbedTLS 3.6"),
    ("pico-wh", "Pico WH", 133, "#E69F00", "...", "PQClean C / mbedTLS 3.6"),
]
DEV = {d[0]: d for d in DEVICES}
MCUS = ["esp32-s3", "stm32-f446re", "pico-wh"]

# common algorithms: (name in the Pi data, name in the MCU data, table label, class, family)
ALGS = [
    ("ML-KEM-768", "ML-KEM-768", "ML-KEM-768", "PQC", "ML-KEM"),
    ("X25519", "X25519", "X25519", "Classical", "ECDH"),
    ("ML-DSA-65", "ML-DSA-65", "ML-DSA-65", "PQC", "ML-DSA"),
    ("Falcon-512", "Falcon-512", "Falcon-512", "PQC", "FN-DSA"),
    ("SLH-DSA-128f", "SPHINCS+-SHA2-128f-simple", r"SLH-DSA-128f$^\dagger$", "PQC", "SLH-DSA"),
    ("ECDSA-P256", "ECDSA-P256", "ECDSA-P256", "Classical", "ECDSA"),
]
KEM_ALGS = ["ML-KEM-768", "X25519"]
SIG_ALGS = ["ML-DSA-65", "Falcon-512", "SLH-DSA-128f", "ECDSA-P256"]
KEM_OPS = ["keygen", "encaps", "decaps"]
SIG_OPS = ["keygen", "sign", "verify"]
OPN = {"keygen": "keygen", "encaps": "encaps", "decaps": "decaps", "sign": "sign", "verify": "verify"}
MCU_TO_PI = {a[1]: a[0] for a in ALGS}
LABEL = {a[0]: a[2] for a in ALGS}
CLASS = {a[0]: a[3] for a in ALGS}
FAMILY = {a[0]: a[4] for a in ALGS}

plt.rcParams.update({
    "font.size": 8, "axes.titlesize": 9, "axes.labelsize": 8, "legend.fontsize": 7.5,
    "xtick.labelsize": 7.5, "ytick.labelsize": 7.5, "axes.spines.top": False, "axes.spines.right": False,
    "figure.dpi": 150, "savefig.bbox": "tight", "pdf.fonttype": 42,
})

# ------------------------------------------------------------------ load
FIELDS = ["median_us", "ci95_lo_us", "ci95_hi_us", "p5_us", "p95_us", "mean_us", "sd_us", "min_us", "max_us"]
rows = []     # dicts with device, placement, algorithm (Pi naming), operation, stats, n, stack
for r in csv.DictReader(open(RES3 / "paper_results.csv")):
    if r["device"] not in ("pi4", "pi0") or r["median_us"] == "":
        continue
    rows.append({"device": r["device"], "placement": "os", "class": r["class"], "family": r["family"],
                 "algorithm": r["algorithm"], "security": r["security"], "operation": r["operation"],
                 **{k: float(r[k]) for k in FIELDS}, "n": int(r["n_trials"]), "stack": ""})
for dev, f in (("esp32-s3", "esp32s3_results.csv"), ("pico-wh", "pico_results.csv"), ("stm32-f446re", "stm32_results.csv")):
    for r in csv.DictReader(open(MCU / f)):
        alg = MCU_TO_PI.get(r["algorithm"], r["algorithm"])
        rows.append({"device": dev, "placement": r["placement"], "class": r["class"], "family": r["family"],
                     "algorithm": alg, "security": r["security"], "operation": r["operation"],
                     **{k: float(r[k]) for k in FIELDS}, "n": int(r["n_trials"]), "stack": int(r["peak_stack_bytes"])})

# primary row per (device, algorithm, operation): ESP32 uses internal SRAM
primary = {}
for r in rows:
    if r["device"] == "esp32-s3" and r["placement"] != "internal":
        continue
    primary[(r["device"], r["algorithm"], r["operation"])] = r


def med(dev, alg, op, key="median_us"):
    return primary[(dev, alg, op)][key]


# ------------------------------------------------------------------ merged CSV
with open(OUT / "all_devices_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["device", "device_label", "cpu_mhz", "implementation", "class", "family", "algorithm", "security",
                "placement", "operation", "median_us", "ci95_lo_us", "ci95_hi_us", "p5_us", "p95_us", "mean_us",
                "sd_us", "min_us", "max_us", "n_trials", "median_mcycles", "peak_stack_bytes"])
    for r in sorted(rows, key=lambda r: ([d[0] for d in DEVICES].index(r["device"]), r["class"], r["algorithm"], r["operation"], r["placement"])):
        d = DEV[r["device"]]
        w.writerow([r["device"], d[1], d[2], d[5], r["class"], r["family"], r["algorithm"], r["security"],
                    r["placement"], r["operation"]] + [f"{r[k]:.2f}" for k in FIELDS] +
                   [r["n"], f"{r['median_us'] * d[2] / 1e6:.3f}", r["stack"]])
print(f"wrote {OUT / 'all_devices_results.csv'}: {len(rows)} rows")


# ------------------------------------------------------------------ helpers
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
    return f"{ms:.3f}"


def fmt_mc(mc):
    if mc >= 1000:
        return f"{mc:,.0f}".replace(",", "{,}")
    if mc >= 100:
        return f"{mc:.0f}"
    if mc >= 10:
        return f"{mc:.1f}"
    return f"{mc:.2f}"


def write_tex(name, caption, label, colspec, header, body, note):
    lines = [r"\begin{table}[t]", r"\centering", r"\small", rf"\caption{{{caption}}}", rf"\label{{{label}}}",
             rf"\begin{{tabular}}{{{colspec}}}", r"\toprule", header + r" \\", r"\midrule"]
    lines += [r if r == r"\midrule" else r + r" \\" for r in body]
    lines += [r"\bottomrule", r"\end{tabular}", r"\par\smallskip{\footnotesize " + note + "}", r"\end{table}"]
    (TAB / f"{name}.tex").write_text("\n".join(lines) + "\n")


DAG = (r"$^\dagger$ On the Pis this is the final FIPS~205 SLH-DSA from liboqs; on the microcontrollers it is "
       r"SPHINCS$^+$-SHA2-128f-simple (round~3.1, PQClean).")
_e = med("esp32-s3", "ECDSA-P256", "sign") / 1000
_o = sorted(med(d, "ECDSA-P256", "sign") / 1000 for d in ("stm32-f446re", "pico-wh"))
ESP_NOTE = (r"$^\ddagger$ The ESP32-S3 classical rows use ESP-IDF's mbedTLS~4.1 through the PSA interface, which is "
            rf"substantially slower than the mbedTLS~3.6 used on the other two microcontrollers (e.g.\ ECDSA P-256 sign {_e:.0f}\,ms "
            rf"against {_o[0]:.0f}--{_o[1]:.0f}\,ms).")
IMPL_NOTE = ("Implementations differ by platform: the Pis run liboqs and OpenSSL (architecture-optimised where available), "
             "the microcontrollers run portable C (PQClean ``clean'' and mbedTLS) without hand-written assembly except mbedTLS's "
             "Cortex-M multiply, so part of the Pi--microcontroller gap is implementation quality, not only hardware. ")
LONG_ALL = all((MCU / f).exists() for f in ("esp32s3_long.log", "pico_long.log", "stm32_long.log"))
CAP_NOTE = ((("Median of up to 1000 trials per operation on every device, stopping after 60\\,s once at least 10 trials are done "
             "(the same protocol on the Pis and the microcontrollers; slow operations therefore have fewer trials, see the per-device tables "
             "and supplementary data); ") if LONG_ALL else
            ("Median of up to 1000 trials on the Pis and up to 200 on the microcontrollers (fewer for slow operations; see the "
             "per-device tables and supplementary data); ")) + "the ESP32-S3 values are with buffers and stack in internal SRAM. ")
CLK = ", ".join(f"{d[1]} {d[2] / 1000:g}\\,GHz" if d[2] >= 1000 else f"{d[1]} {d[2]}\\,MHz" for d in DEVICES)


def cell(dev, alg, text):
    return text + (r"$^\ddagger$" if dev == "esp32-s3" and CLASS[alg] == "Classical" else "")


def time_table(name, caption, label, algs, ops):
    body = []
    for alg in algs:
        for i, op in enumerate(ops):
            first = LABEL[alg] if i == 0 else ""
            cells = [first, OPN[op]] + [cell(d[0], alg, fmt_ms(med(d[0], alg, op))) for d in DEVICES]
            body.append(" & ".join(cells))
        if alg != algs[-1]:
            body.append(r"\midrule")
    header = " & ".join(["Algorithm", "Operation"] + [d[1] for d in DEVICES])
    write_tex(name, caption, label, "ll" + "r" * len(DEVICES), header, body,
              CAP_NOTE + IMPL_NOTE + "Clock speeds: " + CLK + ". "
              + (DAG + " " if any(a == "SLH-DSA-128f" for a in algs) else "") + ESP_NOTE)


time_table("tab_x_kem_time", "Key-encapsulation and key-exchange latency in milliseconds on all five devices "
           "(X25519 ``encaps'' includes generating the ephemeral key).", "tab:x-kem-time", KEM_ALGS, KEM_OPS)
time_table("tab_x_sig_time", "Digital-signature latency in milliseconds on all five devices (130-byte message).",
           "tab:x-sig-time", SIG_ALGS, SIG_OPS)

# cycles table: Mcycles = median time x clock
body = []
all_algs = KEM_ALGS + SIG_ALGS
for alg in all_algs:
    ops = KEM_OPS if alg in KEM_ALGS else SIG_OPS
    for i, op in enumerate(ops):
        cells = [LABEL[alg] if i == 0 else "", OPN[op]]
        for d in DEVICES:
            cells.append(cell(d[0], alg, fmt_mc(med(d[0], alg, op) * d[2] / 1e6)))
        body.append(" & ".join(cells))
    if alg != all_algs[-1]:
        body.append(r"\midrule")
write_tex("tab_x_cycles", "CPU cycles per operation (millions) on all five devices: median latency times clock frequency.",
          "tab:x-cycles", "ll" + "r" * len(DEVICES), " & ".join(["Algorithm", "Operation"] + [d[1] for d in DEVICES]), body,
          "Cycles remove the clock-speed difference but not the micro-architecture: the Cortex-A72/A53 cores are superscalar with SIMD and "
          "the liboqs/OpenSSL code can use that, while the microcontroller cores are in-order and run portable C. " + IMPL_NOTE
          + DAG + " " + ESP_NOTE)

# memory table (MCUs only): peak stack over the algorithm's operations, flash from the footprint files
FOOT = {}
for dev, f in (("esp32-s3", "esp32s3_footprint.csv"), ("pico-wh", "pico_footprint.csv"), ("stm32-f446re", "stm32_footprint.csv")):
    for r in csv.DictReader(open(MCU / f)):
        FOOT[(dev, MCU_TO_PI.get(r["algorithm"], r["algorithm"]))] = int(r["total_flash_bytes"])


def peak_stack(dev, alg):
    ops = KEM_OPS if alg in KEM_ALGS else SIG_OPS
    return max(primary[(dev, alg, op)]["stack"] for op in ops)


kb = lambda b: f"{b / 1024:.1f}"
body = []
for alg in ["ML-KEM-768", "ML-DSA-65", "Falcon-512", "SLH-DSA-128f"]:
    body.append(" & ".join([LABEL[alg]] + [kb(peak_stack(d, alg)) for d in MCUS] +
                           [kb(FOOT[(d, alg)]) if (d, alg) in FOOT else "--" for d in MCUS]))
body.append(r"\midrule")
for alg in ["X25519", "ECDSA-P256"]:
    body.append(" & ".join([LABEL[alg]] + [kb(peak_stack(d, alg)) for d in MCUS] + ["--"] * 3))
mb = {d: FOOT[(d, "mbedTLS(X25519+ECDSA-P256)")] for d in ("pico-wh", "stm32-f446re") if (d, "mbedTLS(X25519+ECDSA-P256)") in FOOT}
body.append(" & ".join(["mbedTLS (X25519 + ECDSA), shared", "", "", "", "--", kb(mb["stm32-f446re"]), kb(mb["pico-wh"])]))
hdr1 = (r"\multirow{2}{*}{Algorithm} & \multicolumn{3}{c}{Peak stack (KiB)} & \multicolumn{3}{c}{Flash (KiB)} \\ "
        r"\cmidrule(lr){2-4} \cmidrule(lr){5-7} ")
hdr2 = " & ".join([""] + ["ESP32-S3", "STM32", "Pico"] * 2)
write_tex("tab_x_memory", "Memory footprint on the three microcontrollers: worst-case peak stack over each algorithm's operations "
          "(identical code, so nearly identical on every board) and flash size of the algorithm code plus its hash function.",
          "tab:x-memory", "lrrrrrr", hdr1 + hdr2, body,
          "RAM available: ESP32-S3 512\\,KiB SRAM plus 8\\,MiB PSRAM, STM32F446RE 128\\,KiB, RP2040 264\\,KiB. Peak stack is measured by "
          "stack painting (accuracy about $\\pm$0.5\\,KiB; heap use is not included). Flash is the linked size of the algorithm's code and "
          "constant tables from symbol sizes; compiler runtime helpers and literal pools are not counted. The ESP32-S3 classical algorithms "
          "were not separated from the rest of the firmware. Pi memory use was not measured. " + DAG)

# slowdown relative to the Pi 4: geometric mean of per-operation latency ratios, per family
fam_ops = {"ML-KEM": ("ML-KEM-768", KEM_OPS), "ECDH": ("X25519", KEM_OPS), "ML-DSA": ("ML-DSA-65", SIG_OPS),
           "FN-DSA": ("Falcon-512", SIG_OPS), "SLH-DSA": ("SLH-DSA-128f", SIG_OPS), "ECDSA": ("ECDSA-P256", SIG_OPS)}
others = [d for d in DEVICES if d[0] != "pi4"]
body = []
slow = {}
for fam, (alg, ops) in fam_ops.items():
    cells = [LABEL[alg]]
    for d in others:
        ratios = [med(d[0], alg, op) / med("pi4", alg, op) for op in ops]
        g = math.exp(sum(math.log(x) for x in ratios) / len(ratios))
        slow[(fam, d[0])] = g
        cells.append(cell(d[0], alg, f"{g:.0f}" if g >= 100 else f"{g:.1f}"))
    body.append(" & ".join(cells))
write_tex("tab_x_slowdown", "Slowdown relative to the Raspberry Pi 4 (geometric mean over the algorithm's three operations of the "
          "ratio of median latencies).", "tab:x-slowdown", "l" + "r" * len(others),
          " & ".join(["Algorithm"] + [d[1] for d in others]), body,
          "Clock-speed ratios to the Pi 4 (1.8\\,GHz): Pi Zero 2 W 1.8, ESP32-S3 7.5, STM32 10, Pico 13.5. Ratios above the clock ratio "
          "reflect micro-architecture and implementation differences (see the cycles table). " + DAG + " " + ESP_NOTE)


# ------------------------------------------------------------------ figures
def panels(name, algs, ops, op_titles, figsize):
    cats = [(alg, LABEL[alg].replace(r"$^\dagger$", "*")) for alg in algs]
    fig, axes = plt.subplots(1, len(ops), figsize=figsize, sharey=True)
    nd = len(DEVICES)
    h = 0.8 / nd
    y = np.arange(len(cats))
    for ax, op, ttl in zip(axes, ops, op_titles):
        for i, d in enumerate(DEVICES):
            vals = np.array([med(d[0], a, op) / 1000.0 for a, _ in cats])
            p5 = np.array([med(d[0], a, op, "p5_us") / 1000.0 for a, _ in cats])
            p95 = np.array([med(d[0], a, op, "p95_us") / 1000.0 for a, _ in cats])
            yy = y + (i - (nd - 1) / 2) * h
            ax.barh(yy, vals, h * 0.92, color=d[3], hatch=d[4], edgecolor="white", linewidth=0.3, label=d[1])
            ax.errorbar(vals, yy, xerr=[np.maximum(vals - p5, 0), np.maximum(p95 - vals, 0)], fmt="none",
                        ecolor="black", elinewidth=0.4, capsize=0.8)
        ax.set_xscale("log")
        ax.set_title(ttl)
        ax.set_xlabel("time (ms)")
        ax.grid(axis="x", alpha=0.25, linewidth=0.4)
        ax.set_axisbelow(True)
    axes[0].set_yticks(y)
    axes[0].set_yticklabels([c[1] for c in cats])
    axes[0].invert_yaxis()
    npqc = sum(1 for a, _ in cats if CLASS[a] == "PQC")
    if 0 < npqc < len(cats):
        for ax in axes:
            ax.axhline(npqc - 0.5, color="black", linewidth=0.5, linestyle=":")
    hnd, lab = axes[0].get_legend_handles_labels()
    fig.legend(hnd, lab, loc="lower center", ncol=nd, frameon=False, bbox_to_anchor=(0.5, -0.06))
    foot = "bars: median; whiskers: 5th-95th percentile (log scale). "
    if any(a == "SLH-DSA-128f" for a, _ in cats):
        foot += "* SPHINCS+ on the microcontrollers, FIPS 205 SLH-DSA on the Pis. "
    foot += "ESP32-S3 classical bars use a slower mbedTLS 4.1."
    fig.text(0.5, -0.12, foot, ha="center", fontsize=6.5)
    fig.tight_layout(w_pad=1.2)
    for ext, kw in (("png", {"dpi": 300}), ("pdf", {})):
        try:
            fig.savefig(FIG / f"{name}.{ext}", **kw)
        except PermissionError:
            print(f"WARNING: {name}.{ext} is locked (open in another program?) - skipped")
    plt.close(fig)


panels("fig_x_kem_time", KEM_ALGS, KEM_OPS, ["Key generation", "Encapsulation", "Decapsulation"], (7.2, 2.3))
panels("fig_x_sig_time", SIG_ALGS, SIG_OPS, ["Key generation", "Sign", "Verify"], (7.2, 3.0))

print("tables:", *(p.name for p in sorted(TAB.glob("tab_x_*.tex"))))
print("figures:", *(p.name for p in sorted(FIG.glob("fig_x_*.*"))))


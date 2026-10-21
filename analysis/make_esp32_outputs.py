#!/usr/bin/env python3
"""
Consolidate the ESP32-S3 (N16R8) results into paper-ready CSVs and LaTeX tables.

Run from anywhere:  python analysis/make_esp32_outputs.py

Inputs (results_mcu/):
  esp32s3_run1_full.log        full run, PQC rows used from here (its classical rows are superseded)
  esp32s3_classical_raw.log    corrected classical rerun (build with -DONLY_CLASSICAL=ON)
  (energy_esp32s3.csv is no longer read: energy is excluded, see INCLUDE_ENERGY)
  benchmarks/esp32-s3/build/   object files, only needed to (re)compute the flash footprint
Outputs:
  results_mcu/esp32s3_results.csv      timing + peak stack, same statistics as the Pi tables
  results_mcu/esp32s3_energy.csv       energy per operation with cross-checks
  results_mcu/esp32s3_footprint.csv    flash / static RAM per algorithm (object-file sizes)
  paper/tables/tab_esp32_{kem_time,sig_time,resources,energy}.tex

The statistics (median + distribution-free 95% CI of the median, p5/p95) are the same as
benchmarks/pi-linux/stats_util.summarize (copied here because that module needs Linux-only imports).
"""
import csv
import math
import statistics
import subprocess
from collections import OrderedDict, defaultdict
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MCU = ROOT / "results_mcu"
TAB = ROOT / "paper" / "tables"
BUILD = ROOT / "benchmarks" / "esp32-s3" / "build"
NM_TOOL = Path(os.environ["ESP_NM"]) if os.environ.get("ESP_NM") else None   # set ESP_NM to xtensa-esp32s3-elf-nm to recompute the footprint
TAB.mkdir(parents=True, exist_ok=True)

CPU_HZ = 240e6
PQC_LOG = MCU / "esp32s3_run1_full.log"
CLASSICAL_LOG = MCU / "esp32s3_classical_raw.log"
LONG_LOG = MCU / "esp32s3_long.log"          # long run with the Pi protocol (1000 trials, 60 s cap); preferred when present
LONG = LONG_LOG.exists()
CAP_S = 60 if LONG else 20

# firmware family -> (class, paper family, display name, security, short display)
META = {
    "ML-KEM-768": ("PQC", "ML-KEM", "L3", "ML-KEM-768"),
    "ML-DSA-65": ("PQC", "ML-DSA", "L3", "ML-DSA-65"),
    "Falcon-512": ("PQC", "FN-DSA", "L1", "Falcon-512"),
    "SPHINCS+-SHA2-128f-simple": ("PQC", "SLH-DSA", "L1", r"SLH-DSA-128f$^\dagger$"),
    "X25519": ("Classical", "ECDH", "128-bit", "X25519"),
    "ECDSA-P256": ("Classical", "ECDSA", "128-bit", "ECDSA-P256"),
}
KEMS = ["ML-KEM-768", "X25519"]
SIGS = ["ML-DSA-65", "Falcon-512", "SPHINCS+-SHA2-128f-simple", "ECDSA-P256"]
PQC_FAMILIES = {"ML-KEM", "ML-DSA", "Falcon", "SLH-DSA"}
PLACEMENTS = ["internal", "psram"]


def summarize(samples):
    s = sorted(samples)
    n = len(s)
    z = 1.96
    j = max(1, math.floor(n / 2 - z * math.sqrt(n) / 2))
    k = min(n, math.ceil(1 + n / 2 + z * math.sqrt(n) / 2))
    pct = lambda p: s[min(n - 1, max(0, math.ceil(p * n) - 1))]
    return {"n": n, "median": statistics.median(s), "mean": statistics.fmean(s),
            "sd": statistics.stdev(s) if n > 1 else 0.0, "min": s[0], "max": s[-1],
            "p5": pct(0.05), "p95": pct(0.95), "ci_lo": s[j - 1], "ci_hi": s[k - 1]}


def parse_log(path, families):
    """Return (samples_us, stack_bytes, sig_bytes, checks) from the LAST boot in the log."""
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    boots = [i for i, x in enumerate(lines) if x.startswith("#META,chip")]
    last = lines[boots[-1]:]
    assert "#DONE" in last, f"{path}: last boot did not finish"
    samples, stack, sigb, checks = defaultdict(list), {}, {}, []
    nrep = {}
    for x in last:
        p = x.split(",")
        if p[0] == "S" and len(p) == 7 and p[2] in families:
            samples[(p[1], p[3], p[4])].append(int(p[6]) / CPU_HZ * 1e6)       # cycles -> microseconds
        elif p[0] == "O" and len(p) == 7 and p[2] in families:
            stack[(p[1], p[3], p[4])] = int(p[6])
            nrep[(p[1], p[3], p[4])] = int(p[5])
        elif p[0] == "M" and len(p) == 6 and p[2] in families:
            sigb[(p[1], p[3])] = int(p[5])
        elif p[0] == "C" and p[2] in families:
            checks.append(p[-1])
        elif p[0] == "E" or "FAIL" in x:
            raise SystemExit(f"{path}: error line in last boot: {x}")
    for k, n in nrep.items():       # the serial link can drop bytes: report any sample lines that did not survive
        got = len(samples.get(k, []))
        if got != n:
            print(f"WARNING {Path(path).name}: {k[1]} {k[2]}: device reported {n} trials but only {got} sample lines survived the serial link (n_trials uses {got})")
    assert checks and all(c == "ok" for c in checks), f"{path}: self-test failure"
    return samples, stack, sigb


if LONG:   # long run (Pi protocol): one log holds every algorithm
    pqc_s, pqc_stack, pqc_sig = parse_log(LONG_LOG, {"ML-KEM", "ML-DSA", "Falcon", "SLH-DSA", "ECDH", "ECDSA"})
    cl_s, cl_stack, cl_sig = {}, {}, {}
else:     # first pass: PQC rows from the full run, classical rows from the rerun
    pqc_s, pqc_stack, pqc_sig = parse_log(PQC_LOG, {"ML-KEM", "ML-DSA", "Falcon", "SLH-DSA"})
    cl_s, cl_stack, cl_sig = parse_log(CLASSICAL_LOG, {"ECDH", "ECDSA"})
samples = {**pqc_s, **cl_s}
stack = {**pqc_stack, **cl_stack}
sigbytes = {**pqc_sig, **cl_sig}
stats = {k: summarize(v) for k, v in samples.items()}          # key: (placement, alg, op)
for k, v in stats.items():
    v["stack"] = stack[k]


# ------------------------------------------------------------------ results CSV
with open(MCU / "esp32s3_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["device", "class", "family", "algorithm", "security", "placement", "operation", "median_us",
                "ci95_lo_us", "ci95_hi_us", "p5_us", "p95_us", "mean_us", "sd_us", "min_us", "max_us",
                "n_trials", "peak_stack_bytes"])
    for (plc, alg, op), s in sorted(stats.items(), key=lambda kv: (list(META).index(kv[0][1]), kv[0][0], kv[0][2])):
        m = META[alg]
        w.writerow(["esp32-s3", m[0], m[1], alg, m[2], plc, op] +
                   [f"{s[k]:.2f}" for k in ("median", "ci_lo", "ci_hi", "p5", "p95", "mean", "sd", "min", "max")] +
                   [s["n"], s["stack"]])


# ------------------------------------------------------------------ flash footprint
def footprint():
    """Per-algorithm sizes of the symbols that survive linking (nm -S -l on the final ELF).

    Symbols are attributed to an algorithm by the source directory recorded in the debug info and
    classified by address: flash code 0x42xxxxxx, flash constant data 0x3Cxxxxxx, anything else
    (IRAM code, .data, .bss) counts as RAM. Literal pools and compiler helpers have no symbol and are
    not included (they are small: the attributable sum matches the image-size difference to ~4%).
    """
    out = MCU / "esp32s3_footprint.csv"
    elf = BUILD / "pqc_bench_esp32s3.elf"
    if elf.exists() and NM_TOOL:
        txt = subprocess.run([str(NM_TOOL), "-S", "-l", "-C", str(elf)], capture_output=True, text=True).stdout
        groups = defaultdict(lambda: {"code": 0, "const": 0, "ram": 0})
        for ln in txt.splitlines():
            parts = ln.split("\t")
            head = parts[0].split(None, 3)
            if len(parts) < 2 or len(head) < 4:
                continue
            try:
                addr, size = int(head[0], 16), int(head[1], 16)
            except ValueError:
                continue
            path = parts[1].replace("\\", "/")
            key = None
            for g in ("ml-kem-768", "ml-dsa-65", "falcon-512", "sphincs-sha2-128f-simple"):
                if f"/{g}/clean/" in path:
                    key = g
            if "PQClean/common/fips202" in path:
                key = "fips202"
            elif "PQClean/common/sha2" in path:
                key = "sha2"
            if key:
                kind = "code" if 0x42000000 <= addr < 0x44000000 else "const" if 0x3C000000 <= addr < 0x3E000000 else "ram"
                groups[key][kind] += size
        rows = []
        for alg, g, h in (("ML-KEM-768", "ml-kem-768", "fips202"), ("ML-DSA-65", "ml-dsa-65", "fips202"),
                          ("Falcon-512", "falcon-512", "fips202"),
                          ("SPHINCS+-SHA2-128f-simple", "sphincs-sha2-128f-simple", "sha2")):
            a, b = groups[g], groups[h]
            rows.append([alg, a["code"], a["const"], a["ram"], b["code"] + b["const"], b["ram"],
                         a["code"] + a["const"] + b["code"] + b["const"], a["ram"] + b["ram"]])
        with open(out, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["algorithm", "code_bytes", "const_data_bytes", "ram_bytes", "hash_flash_bytes",
                        "hash_ram_bytes", "total_flash_bytes", "total_static_ram_bytes"])
            w.writerows(rows)
    return {r["algorithm"]: {k: int(v) for k, v in r.items() if k != "algorithm"}
            for r in csv.DictReader(open(out))}


fp = footprint()


# ------------------------------------------------------------------ energy CSV
# Energy data is NOT used: the USB meter's mAh counter and its current display disagree by ~4x (checked on the
# STM32 and ESP32 boards) and it reads nothing for the Pico, so absolute energy is unvalidated. Raw loop results are
# kept in results_mcu/unvalidated_energy/. Set to True only after the meter has been calibrated.
INCLUDE_ENERGY = False
if INCLUDE_ENERGY:
    ENERGY_MAP = OrderedDict([("kem_enc", ("ML-KEM-768", "encaps")), ("dsa_sign", ("ML-DSA-65", "sign")),
                              ("fal_sign", ("Falcon-512", "sign")), ("slh_sign", ("SPHINCS+-SHA2-128f-simple", "sign")),
                              ("x_derive", ("X25519", "decaps"))])
    erows = {r["op"]: r for r in csv.DictReader(open(MCU / "energy_esp32s3.csv"))}
    spin_w = float(erows["spin"]["avg_power_W"])
    energy = OrderedDict()
    with open(MCU / "esp32s3_energy.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "operation", "loop_s", "n_ops", "time_per_op_ms", "benchmark_mean_ms", "time_dev_pct",
                    "mAh", "volts", "avg_power_W", "energy_mJ_per_op_gross", "energy_uncertainty_pct",
                    "spin_power_W", "energy_mJ_per_op_above_spin"])
        for key, (alg, op) in ENERGY_MAP.items():
            r = erows[key]
            el, n, mah, volts, pw = float(r["elapsed_s"]), int(r["n_ops"]), float(r["mAh"]), float(r["volts"]), float(r["avg_power_W"])
            t_ms = el / n * 1000
            bench = stats[("internal", alg, op)]["mean"] / 1000
            mj = mah / 1000 * volts * 3600 / n * 1000
            unc = 0.5 / mah * 100                                    # +-0.5 mAh display resolution
            above = (pw - spin_w) * t_ms                              # W * ms = mJ; can be ~0 or negative (see paper note)
            energy[key] = {"alg": alg, "op": op, "t_ms": t_ms, "mj": mj, "p": pw, "unc": unc, "n": n}
            w.writerow([alg, op, f"{el:.1f}", n, f"{t_ms:.3f}", f"{bench:.3f}", f"{(t_ms / bench - 1) * 100:+.1f}",
                        f"{mah:g}", volts, f"{pw:.4f}", f"{mj:.2f}", f"{unc:.1f}", f"{spin_w:.4f}", f"{above:.2f}"])


# ------------------------------------------------------------------ LaTeX
MAX_TRIALS = 1000 if LONG else 200
DAGGER = (r"$^\dagger$ SPHINCS$^+$-SHA2-128f-simple (PQClean), the round-3.1 scheme standardised as SLH-DSA; "
          r"it may differ slightly from the final FIPS~205 algorithm.")
TEX_NAMES = {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps", "sign": "Sign", "verify": "Verify"}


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


def write_tex(name, caption, label, colspec, header, rows, note):
    lines = [r"\begin{table}[t]", r"\centering", r"\small", rf"\caption{{{caption}}}", rf"\label{{{label}}}",
             rf"\begin{{tabular}}{{{colspec}}}", r"\toprule", header + r" \\", r"\midrule"]
    lines += [r if r == r"\midrule" else r + r" \\" for r in rows]
    lines += [r"\bottomrule", r"\end{tabular}", r"\par\smallskip{\footnotesize " + note + "}", r"\end{table}"]
    (TAB / f"{name}.tex").write_text("\n".join(lines) + "\n")


def time_table(name, caption, label, algs, ops):
    rows = []
    for alg in algs:
        cells = [META[alg][3]]
        for plc in PLACEMENTS:
            cells += [fmt_ms(stats[(plc, alg, op)]["median"]) for op in ops]
        rows.append(" & ".join(cells))
        if alg == [a for a in algs if META[a][0] == "PQC"][-1] and any(META[a][0] == "Classical" for a in algs):
            rows.append(r"\midrule")
    nc = len(ops)
    head = (rf"\multirow{{2}}{{*}}{{Algorithm}} & \multicolumn{{{nc}}}{{c}}{{Internal SRAM}} & "
            rf"\multicolumn{{{nc}}}{{c}}{{External PSRAM}} \\ "
            rf"\cmidrule(lr){{2-{1 + nc}}} \cmidrule(lr){{{2 + nc}-{1 + 2 * nc}}} ")
    head += " & ".join([""] + [TEX_NAMES[o] for o in ops] * 2)
    capped = []
    for alg in algs:
        for op in ops:
            ns = [stats[(plc, alg, op)]["n"] for plc in PLACEMENTS]
            if min(ns) < MAX_TRIALS:
                rng = str(min(ns)) if min(ns) == max(ns) else f"{min(ns)}--{max(ns)}"
                capped.append(f"{META[alg][3]} {op} {rng}")
    note = (f"Median of up to {MAX_TRIALS} trials per operation"
            + (f" (fewer for operations capped at {CAP_S}\\,s: {'; '.join(capped)} trials)" if capped else "")
            + "; 95\\% CIs, p5/p95 and raw samples are in the supplementary data. "
            "PQC code is PQClean portable C, classical code is the mbedTLS bundled with ESP-IDF~v6.1. "
            "The working buffers and the task stack are placed in the memory named in the column header."
            + (" " + DAGGER if any("128f" in a for a in algs) else ""))
    write_tex(name, caption, label, "l" + "r" * (2 * nc), head, rows, note)


time_table("tab_esp32_kem_time",
           "ESP32-S3 key-encapsulation / key-exchange latency in milliseconds at 240\\,MHz. "
           "X25519 ``encaps'' includes generating the ephemeral key.",
           "tab:esp32-kem-time", KEMS, ["keygen", "encaps", "decaps"])
time_table("tab_esp32_sig_time",
           "ESP32-S3 digital-signature latency in milliseconds at 240\\,MHz (130-byte message).",
           "tab:esp32-sig-time", SIGS, ["keygen", "sign", "verify"])


def kb(b):
    return f"{b / 1024:.1f}"


# resources: peak stack (internal placement, same in PSRAM), flash, static RAM, signature size
rows = []
for alg in KEMS + SIGS:
    m = META[alg]
    ops = ["keygen", "encaps", "decaps"] if alg in KEMS else ["keygen", "sign", "verify"]
    pk = max(stats[("internal", alg, op)]["stack"] for op in ops)
    f = fp.get(alg)
    flash = kb(f["total_flash_bytes"]) if f else "--"
    ram = (kb(f["total_static_ram_bytes"]) if f["total_static_ram_bytes"] else "0") if f else "--"
    rows.append(f"{m[3]} & {kb(pk)} & {flash} & {ram}")
write_tex("tab_esp32_resources",
          "ESP32-S3 memory footprint per algorithm: worst-case peak stack over its operations, and flash and static RAM "
          "of the algorithm's code (sizes in KiB).",
          "tab:esp32-resources", "lrrr", r"Algorithm & Peak stack & Flash & Static RAM", rows,
          "Peak stack is measured by stack painting around a single call (accuracy about $\\pm$0.5\\,KiB; heap use is not "
          "included, so the mbedTLS rows understate their memory). Flash is the linked size of the algorithm's code and "
          "constant tables plus its hash code (Keccak or SHA-256), taken from symbol sizes in the final firmware; "
          "literal pools are not counted. Static RAM is the algorithm's own .data/.bss/IRAM use. " + DAGGER)

if INCLUDE_ENERGY:
    # energy
    rows = []
    for key, e in energy.items():
        rows.append(f"{META[e['alg']][3]} {TEX_NAMES[e['op']].lower() if e['op'] != 'decaps' else 'derive'} & "
                    f"{fmt_ms(e['t_ms'] * 1000)} & {e['p']:.2f} & {fmt_ms(e['mj'] * 1000)} & $\\pm${e['unc']:.0f}\\%")
    write_tex("tab_esp32_energy",
              "ESP32-S3 energy per operation measured as 600\\,s back-to-back loops of a single operation (whole development board, USB 5\\,V).",
              "tab:esp32-energy", "lrrrr", r"Operation & Time (ms) & Power (W) & Energy (mJ) & Uncertainty", rows,
              f"Energy = charge $\\times$ voltage / number of operations, from a USB meter with 1\\,mAh resolution. "
              f"A busy-wait loop on the same board draws {spin_w:.2f}\\,W; idle current is below the meter's threshold, so no idle baseline is subtracted. "
              "The values are board-level (they include the USB-UART bridge, regulator and LED) and are single measurements. "
              "Times come from the loop itself and can differ from the timing benchmark by a few percent (different firmware build). "
              "Uncertainty is the $\\pm$0.5\\,mAh display resolution only. " + DAGGER)

print("wrote:", *(p.name for p in sorted(MCU.glob("esp32s3_*.csv")) if "raw" not in p.name))
print("tables:", *(p.name for p in sorted(TAB.glob("tab_esp32_*.tex"))))

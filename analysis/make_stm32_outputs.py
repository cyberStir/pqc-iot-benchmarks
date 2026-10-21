#!/usr/bin/env python3
"""
Consolidate the ST Nucleo-F446RE (STM32F446RE) results into paper-ready CSVs and LaTeX tables.

Run from anywhere:  python analysis/make_stm32_outputs.py

Inputs (results_mcu/):
  stm32_raw.log              full run, PQC rows used from here (its classical rows are superseded)
  stm32_classical_raw.log    classical rerun with the mbedTLS fixed-point tables on (build with -DONLY_CLASSICAL=ON)
  energy_stm32.csv           600 s single-operation loops; optional (not measured so far)
  benchmarks/stm32/build_dbg debug-info build of the final configuration, for flash sizes
Samples in the logs are DWT CPU cycles at 180 MHz and are converted to microseconds here.
Outputs:
  results_mcu/stm32_results.csv     timing + peak stack, same statistics as the Pi / ESP32 / Pico tables
  results_mcu/stm32_footprint.csv   flash per algorithm (+ shared mbedTLS), from linked symbol sizes
  results_mcu/stm32_energy.csv, paper/tables/tab_stm32_energy.tex    (only if energy_stm32.csv exists)
  paper/tables/tab_stm32_{kem_time,sig_time,resources}.tex

Same conventions as make_esp32_outputs.py (median + distribution-free 95% CI of the median, p5/p95).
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
ELF = ROOT / "benchmarks" / "stm32" / "build_dbg" / "pqc_bench.elf"
NM_TOOL = Path(os.environ.get("ARM_NM", "arm-none-eabi-nm"))   # set ARM_NM to the full path to recompute the flash footprint from the ELF
TAB.mkdir(parents=True, exist_ok=True)

PQC_LOG = MCU / "stm32_raw.log"
CLASSICAL_LOG = MCU / "stm32_classical_raw.log"
LONG_LOG = MCU / "stm32_long.log"            # long run with the Pi protocol (1000 trials, 60 s cap); preferred when present
LONG = LONG_LOG.exists()
CAP_S = 60 if LONG else 20
CPU_HZ = 180e6
PLC = "sram"
MAX_TRIALS = 1000 if LONG else 200

META = {  # firmware parameter set -> (class, paper family, security, table label)
    "ML-KEM-768": ("PQC", "ML-KEM", "L3", "ML-KEM-768"),
    "ML-DSA-65": ("PQC", "ML-DSA", "L3", "ML-DSA-65"),
    "Falcon-512": ("PQC", "FN-DSA", "L1", "Falcon-512"),
    "SPHINCS+-SHA2-128f-simple": ("PQC", "SLH-DSA", "L1", r"SLH-DSA-128f$^\dagger$"),
    "X25519": ("Classical", "ECDH", "128-bit", "X25519"),
    "ECDSA-P256": ("Classical", "ECDSA", "128-bit", "ECDSA-P256"),
}
KEMS = ["ML-KEM-768", "X25519"]
SIGS = ["ML-DSA-65", "Falcon-512", "SPHINCS+-SHA2-128f-simple", "ECDSA-P256"]
DAGGER = (r"$^\dagger$ SPHINCS$^+$-SHA2-128f-simple (PQClean), the round-3.1 scheme standardised as SLH-DSA; "
          r"it may differ slightly from the final FIPS~205 algorithm.")
TEX_NAMES = {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps", "sign": "Sign", "verify": "Verify"}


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
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    boots = [i for i, x in enumerate(lines) if x.startswith("#META,chip")]
    last = lines[boots[-1]:]
    assert "#DONE" in last, f"{path}: last boot did not finish"
    samples, stack, sigb, checks = defaultdict(list), {}, {}, []
    nrep = {}
    for x in last:
        p = x.split(",")
        if p[0] == "S" and len(p) == 7 and p[2] in families:
            samples[(p[1], p[3], p[4])].append(int(p[6]) / CPU_HZ * 1e6)  # cycles -> microseconds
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
stats = {k: summarize(v) for k, v in samples.items()}                      # key: (placement, alg, op)
for k, v in stats.items():
    v["stack"] = stack[k]

# ------------------------------------------------------------------ results CSV
with open(MCU / "stm32_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["device", "class", "family", "algorithm", "security", "placement", "operation", "median_us",
                "ci95_lo_us", "ci95_hi_us", "p5_us", "p95_us", "mean_us", "sd_us", "min_us", "max_us",
                "n_trials", "peak_stack_bytes"])
    for (plc, alg, op), s in sorted(stats.items(), key=lambda kv: (list(META).index(kv[0][1]), kv[0][2])):
        m = META[alg]
        w.writerow(["stm32-f446re", m[0], m[1], alg, m[2], plc, op] +
                   [f"{s[k]:.2f}" for k in ("median", "ci_lo", "ci_hi", "p5", "p95", "mean", "sd", "min", "max")] +
                   [s["n"], s["stack"]])


# ------------------------------------------------------------------ flash footprint
def footprint():
    # NOTE: benchmarks/stm32/src/linker.ld links .rodata into the .text output section, so nm labels constant
    # tables as code: const_data_bytes is 0 and code_bytes includes them. Only the totals are meaningful here.
    out = MCU / "stm32_footprint.csv"
    if ELF.exists() and NM_TOOL.exists():
        txt = subprocess.run([str(NM_TOOL), "-S", "-l", "-C", str(ELF)], capture_output=True, text=True).stdout
        groups = defaultdict(lambda: {"code": 0, "const": 0, "ram": 0})
        for ln in txt.splitlines():
            parts = ln.split("\t")
            head = parts[0].split(None, 3)
            if len(parts) < 2 or len(head) < 4:
                continue
            try:
                size = int(head[1], 16)
            except ValueError:
                continue
            typ, path = head[2], parts[1].replace("\\", "/")
            key = None
            for g in ("ml-kem-768", "ml-dsa-65", "falcon-512", "sphincs-sha2-128f-simple"):
                if f"/{g}/clean/" in path:
                    key = g
            if "PQClean/common/fips202" in path:
                key = "fips202"
            elif "PQClean/common/sha2" in path:
                key = "sha2"
            elif "/mbedtls/library/" in path:
                key = "mbedtls"
            if key:
                kind = "code" if typ in "tT" else "const" if typ in "rR" else "ram"
                groups[key][kind] += size
        rows = []
        for alg, g, h in (("ML-KEM-768", "ml-kem-768", "fips202"), ("ML-DSA-65", "ml-dsa-65", "fips202"),
                          ("Falcon-512", "falcon-512", "fips202"),
                          ("SPHINCS+-SHA2-128f-simple", "sphincs-sha2-128f-simple", "sha2")):
            a, b = groups[g], groups[h]
            rows.append([alg, a["code"], a["const"], a["ram"], b["code"] + b["const"], b["ram"],
                         a["code"] + a["const"] + b["code"] + b["const"], a["ram"] + b["ram"]])
        m = groups["mbedtls"]
        rows.append(["mbedTLS(X25519+ECDSA-P256)", m["code"], m["const"], m["ram"], 0, 0, m["code"] + m["const"], m["ram"]])
        with open(out, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["algorithm", "code_bytes", "const_data_bytes", "ram_bytes", "hash_flash_bytes",
                        "hash_ram_bytes", "total_flash_bytes", "total_static_ram_bytes"])
            w.writerows(rows)
    return {r["algorithm"]: {k: int(v) for k, v in r.items() if k != "algorithm"}
            for r in csv.DictReader(open(out))}


fp = footprint()


# ------------------------------------------------------------------ LaTeX helpers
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


def kb(b):
    return f"{b / 1024:.1f}"


def write_tex(name, caption, label, colspec, header, rows, note):
    lines = [r"\begin{table}[t]", r"\centering", r"\small", rf"\caption{{{caption}}}", rf"\label{{{label}}}",
             rf"\begin{{tabular}}{{{colspec}}}", r"\toprule", header + r" \\", r"\midrule"]
    lines += [r if r == r"\midrule" else r + r" \\" for r in rows]
    lines += [r"\bottomrule", r"\end{tabular}", r"\par\smallskip{\footnotesize " + note + "}", r"\end{table}"]
    (TAB / f"{name}.tex").write_text("\n".join(lines) + "\n")


def time_table(name, caption, label, algs, ops):
    rows = []
    for alg in algs:
        rows.append(" & ".join([META[alg][3]] + [fmt_ms(stats[(PLC, alg, op)]["median"]) for op in ops]))
        if alg == [a for a in algs if META[a][0] == "PQC"][-1] and any(META[a][0] == "Classical" for a in algs):
            rows.append(r"\midrule")
    capped = []
    for alg in algs:
        for op in ops:
            n = stats[(PLC, alg, op)]["n"]
            if n < MAX_TRIALS:
                capped.append(f"{META[alg][3]} {op} {n}")
    note = (f"Median of up to {MAX_TRIALS} trials per operation"
            + (f" (fewer for operations capped at {CAP_S}\\,s: {'; '.join(capped)} trials)" if capped else "")
            + "; 95\\% CIs, p5/p95 and raw samples are in the supplementary data. "
            "PQC code is PQClean portable C, classical code is mbedTLS~3.6 (generic C with the Cortex-M multiply assembly, fixed-point tables on, no hardware acceleration). "
            "Code runs from flash (ART accelerator on), stack and buffers are in SRAM; no interrupts are enabled during timing."
            + (" " + DAGGER if any("128f" in a for a in algs) else ""))
    write_tex(name, caption, label, "l" + "r" * len(ops),
              " & ".join(["Algorithm"] + [TEX_NAMES[o] for o in ops]), rows, note)


time_table("tab_stm32_kem_time",
           "ST Nucleo-F446RE (STM32F446RE, Cortex-M4F at 180\\,MHz) key-encapsulation / key-exchange latency in milliseconds. "
           "X25519 ``encaps'' includes generating the ephemeral key.",
           "tab:stm32-kem-time", KEMS, ["keygen", "encaps", "decaps"])
time_table("tab_stm32_sig_time",
           "ST Nucleo-F446RE (STM32F446RE at 180\\,MHz) digital-signature latency in milliseconds (130-byte message).",
           "tab:stm32-sig-time", SIGS, ["keygen", "sign", "verify"])

# resources
rows = []
for alg in ["ML-KEM-768", "ML-DSA-65", "Falcon-512", "SPHINCS+-SHA2-128f-simple"]:
    ops = ["keygen", "encaps", "decaps"] if alg in KEMS else ["keygen", "sign", "verify"]
    pk = max(stats[(PLC, alg, op)]["stack"] for op in ops)
    f = fp[alg]
    rows.append(f"{META[alg][3]} & {kb(pk)} & {kb(f['total_flash_bytes'])} & {kb(f['total_static_ram_bytes']) if f['total_static_ram_bytes'] else '0'}")
pk = max(stats[(PLC, a, op)]["stack"] for a in ("X25519", "ECDSA-P256") for op in ("keygen", "encaps", "decaps", "sign", "verify")
         if (PLC, a, op) in stats)
m = fp["mbedTLS(X25519+ECDSA-P256)"]
rows.append(r"\midrule")
ram_m = m['total_static_ram_bytes']
rows.append(f"X25519 + ECDSA-P256 (mbedTLS) & {kb(pk)} & {kb(m['total_flash_bytes'])} & {'0' if ram_m == 0 else ('<0.1' if ram_m < 103 else kb(ram_m))}")
write_tex("tab_stm32_resources",
          "STM32F446RE memory footprint: worst-case peak stack over each algorithm's operations, and flash and static RAM "
          "of its code (sizes in KiB; the STM32F446RE has 128\\,KiB of SRAM and 512\\,KiB of flash).",
          "tab:stm32-resources", "lrrr", r"Algorithm & Peak stack & Flash & Static RAM", rows,
          "Peak stack is measured by stack painting around a single call (accuracy about $\\pm$0.25\\,KiB). mbedTLS allocates "
          "its working memory from a separate 10\\,KiB static arena, which is not counted. Flash is the linked size of the algorithm's code and constant tables plus its hash "
          "code (Keccak or SHA-256), taken from symbol sizes in the final firmware (compiler runtime helpers such as the 64-bit "
          "multiply/divide routines are not counted); X25519 and ECDSA share one mbedTLS build (bignum, ECP, ASN.1, SHA-256). "
          "Static RAM is the algorithm's own .data/.bss use. " + DAGGER)

# ------------------------------------------------------------------ energy (optional)
ENERGY_MAP = OrderedDict([("kem_enc", ("ML-KEM-768", "encaps")), ("dsa_sign", ("ML-DSA-65", "sign")),
                          ("fal_sign", ("Falcon-512", "sign")), ("slh_sign", ("SPHINCS+-SHA2-128f-simple", "sign")),
                          ("x_derive", ("X25519", "decaps"))])
# Energy data is NOT used: the USB meter's mAh counter and its current display disagree by ~4x (checked on the
# STM32 and ESP32 boards) and it reads nothing for the Pico, so absolute energy is unvalidated. Raw loop results are
# kept in results_mcu/unvalidated_energy/. Set to True only after the meter has been calibrated.
INCLUDE_ENERGY = False
efile = MCU / "energy_stm32.csv"
# a file with only a 0 mAh reading (meter below its threshold) is not energy data
if INCLUDE_ENERGY and efile.exists() and any(r["op"] in ENERGY_MAP and float(r["mAh"]) > 0 for r in csv.DictReader(open(efile))):
    erows = {r["op"]: r for r in csv.DictReader(open(efile))}
    spin_w = float(erows["spin"]["avg_power_W"]) if "spin" in erows else float("nan")
    energy = OrderedDict()
    with open(MCU / "stm32_energy.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "operation", "loop_s", "n_ops", "time_per_op_ms", "benchmark_mean_ms", "time_dev_pct",
                    "mAh", "volts", "avg_power_W", "energy_mJ_per_op_gross", "energy_uncertainty_pct", "spin_power_W"])
        for key, (alg, op) in ENERGY_MAP.items():
            if key not in erows:
                continue
            r = erows[key]
            el, n, mah, volts, pw = float(r["elapsed_s"]), int(r["n_ops"]), float(r["mAh"]), float(r["volts"]), float(r["avg_power_W"])
            t_ms = el / n * 1000
            bench = stats[(PLC, alg, op)]["mean"] / 1000
            mj = mah / 1000 * volts * 3600 / n * 1000
            unc = 0.5 / mah * 100
            energy[key] = {"alg": alg, "op": op, "t_ms": t_ms, "mj": mj, "p": pw, "unc": unc}
            w.writerow([alg, op, f"{el:.1f}", n, f"{t_ms:.3f}", f"{bench:.3f}", f"{(t_ms / bench - 1) * 100:+.1f}",
                        f"{mah:g}", volts, f"{pw:.4f}", f"{mj:.2f}", f"{unc:.1f}", f"{spin_w:.4f}"])
    rows = [f"{META[e['alg']][3]} {TEX_NAMES[e['op']].lower() if e['op'] != 'decaps' else 'derive'} & "
            f"{fmt_ms(e['t_ms'] * 1000)} & {e['p']:.2f} & {fmt_ms(e['mj'] * 1000)} & $\\pm${e['unc']:.0f}\\%" for e in energy.values()]
    write_tex("tab_stm32_energy",
              "STM32 Nucleo-F446RE energy per operation measured as 600\\,s back-to-back loops of a single operation "
              "(whole development board, USB 5\\,V).",
              "tab:stm32-energy", "lrrrr", r"Operation & Time (ms) & Power (W) & Energy (mJ) & Uncertainty", rows,
              f"Energy = charge $\\times$ voltage / number of operations, from a USB meter with 1\\,mAh resolution. "
              f"A busy-wait loop on the same board draws {spin_w:.3f}\\,W. The values are board-level and single measurements. "
              "Uncertainty is the $\\pm$0.5\\,mAh display resolution only. " + DAGGER)

print("wrote:", *(p.name for p in sorted(MCU.glob("stm32_*.csv"))))
print("tables:", *(p.name for p in sorted(TAB.glob("tab_stm32_*.tex"))))

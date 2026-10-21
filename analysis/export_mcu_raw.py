#!/usr/bin/env python3
"""
Export the microcontroller measurement logs in the same file layout as the Pi results (results_v3):

    results_mcu/export/<device>_raw.csv      every timed sample:  family,parameter_set,operation,trial,time_us,placement,cycles
    results_mcu/export/<device>_oplog.csv    one row per operation: n_trials, total timed seconds, peak stack, protocol
    results_mcu/export/<device>_meta.json    firmware/toolchain/library versions, clocks, protocol, source logs, binary hashes

Run from anywhere:  python analysis/export_mcu_raw.py
Source logs are read-only; this script only reformats them. Time is converted from CPU cycles (ESP32-S3, STM32) to microseconds
(the Pico logs microseconds directly). The sample logs list every trial, so nothing is lost in the conversion.
"""
import csv
import hashlib
import json
from collections import OrderedDict, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MCU = ROOT / "results_mcu"
OUT = MCU / "export"
OUT.mkdir(parents=True, exist_ok=True)

PQC_FAMILIES = {"ML-KEM", "ML-DSA", "Falcon", "SLH-DSA"}
CLASSICAL_FAMILIES = {"ECDH", "ECDSA"}
FAMILY_NAME = {"Falcon": "FN-DSA"}          # the Pi files call Falcon's family FN-DSA


def sha256(p):
    p = Path(p)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None


def parse(path, families, hz):
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    boots = [i for i, x in enumerate(lines) if x.startswith("#META,chip")]
    last = lines[boots[-1]:]
    assert "#DONE" in last, f"{path}: last boot did not finish"
    meta, samples, stack, sigb, checks, nrep = {}, OrderedDict(), {}, {}, [], {}
    for x in last:
        p = x.split(",")
        if p[0] == "#META" and len(p) >= 3:
            meta.setdefault(p[1], p[2])
        elif p[0] == "S" and len(p) == 7 and p[2] in families:
            samples.setdefault((p[1], p[2], p[3], p[4]), []).append(int(p[6]))
        elif p[0] == "O" and len(p) == 7 and p[2] in families:
            stack[(p[1], p[2], p[3], p[4])] = int(p[6])
            nrep[(p[1], p[2], p[3], p[4])] = int(p[5])
        elif p[0] == "M" and len(p) == 6 and p[2] in families:
            sigb[(p[1], p[3])] = int(p[5])
        elif p[0] == "C" and p[2] in families:
            checks.append(",".join(p[1:]))
        elif p[0] == "E" or "FAIL" in x:
            raise SystemExit(f"{path}: error line: {x}")
    return {"meta": meta, "samples": samples, "stack": stack, "nrep": nrep, "sigbytes": sigb, "checks": checks,
            "hz": hz, "boots_in_log": len(boots)}


DEVICES = {
    "esp32s3": {
        "label": "ESP32-S3-N16R8", "hz": 240e6, "cycles": True,
        "sources": [("esp32s3_run1_full.log", PQC_FAMILIES, "PQC rows (first full run; its classical rows are superseded)"),
                    ("esp32s3_classical_raw.log", CLASSICAL_FAMILIES, "classical rows (rerun after fixing the keygen timing)")],
        "meta": {
            "core": "Xtensa LX7 (dual core; benchmark pinned to core 1 under FreeRTOS)", "clock_hz": 240000000,
            "ram": "512 KiB SRAM + 8 MiB octal PSRAM; flash 16 MiB",
            "timer": "CPU cycle counter (CCOUNT), converted to us at 240 MHz",
            "placements": "internal = task stack and buffers in internal SRAM; psram = in external PSRAM",
            "toolchain": "xtensa-esp32s3-elf-gcc crosstool-NG esp-15.2.0_20251204 (GCC 15.2.0), -O2 (CONFIG_COMPILER_OPTIMIZATION_PERF)",
            "sdk": "ESP-IDF v6.1",
            "pqc_library": "PQClean 'clean' portable C, commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f",
            "classical_library": "mbedTLS 4.1.0 bundled with ESP-IDF v6.1, PSA API (X25519, ECDSA P-256 randomized)",
            "firmware_binary_sha256": "not retained for the benchmark builds (the build directory was later rebuilt for the energy loops)",
            "source": "benchmarks/esp32-s3/main/main.c (benchmark path unchanged except the classical keygen now includes the public-key export)",
            "stack": "160 KiB task stack", "notes": ["task watchdogs disabled; FreeRTOS tick interrupts remain (100 Hz) and perturb timing by <0.1 %"],
        },
    },
    "stm32f446re": {
        "label": "STM32F446RE (Nucleo-F446RE)", "hz": 180e6, "cycles": True,
        "sources": [("stm32_raw.log", PQC_FAMILIES, "PQC rows (first full run; its classical rows used ECP_FIXED_POINT_OPTIM=0 and are superseded)"),
                    ("stm32_classical_raw.log", CLASSICAL_FAMILIES, "classical rows (rerun with ECP_FIXED_POINT_OPTIM=1, as on the Pico)")],
        "meta": {
            "core": "Cortex-M4F", "clock_hz": 180000000, "clock_source": "PLL from the ST-Link 8 MHz MCO (HSE bypass), over-drive on",
            "ram": "128 KiB SRAM; flash 512 KiB (ART accelerator and prefetch on, 5 wait states)",
            "timer": "DWT cycle counter, converted to us at 180 MHz; no interrupts enabled",
            "placements": "sram only",
            "toolchain": "Arm GNU Toolchain 14.3.Rel1 (GCC 14.3.1), -O2, -mcpu=cortex-m4 -mfloat-abi=hard -mfpu=fpv4-sp-d16",
            "sdk": "bare metal, no HAL (registers written directly), newlib-nano",
            "pqc_library": "PQClean 'clean' portable C, commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f",
            "classical_library": "mbedTLS 3.6.6 (pico-sdk lib/mbedtls submodule 0bebf8b8c7f07abe3571ded48a11aa907a1ffb20), 10 KiB static arena, ECDSA randomized",
            "firmware_binary_sha256": {"full_run_pqc": sha256(ROOT / "benchmarks/stm32/build_run1_pqc.bin"),
                                       "classical_rerun": sha256(ROOT / "benchmarks/stm32/build_classical/pqc_bench.bin")},
            "source": "benchmarks/stm32/src/main.c, linker.ld, startup.c",
            "stack": "84 KiB static stack placed at the bottom of SRAM (overflow faults)", "notes": [],
        },
    },
    "pico": {
        "label": "Raspberry Pi Pico WH (RP2040)", "hz": 133e6, "cycles": False,
        "sources": [("pico_raw.log", PQC_FAMILIES | CLASSICAL_FAMILIES, "all rows (single run)")],
        "meta": {
            "core": "Cortex-M0+ (core 0 only)", "clock_hz": 133000000, "clock_source": "PLL, set_sys_clock_khz(133000)",
            "ram": "264 KiB SRAM; 2 MiB flash, code executes from flash through the XIP cache",
            "timer": "RP2040 1 MHz hardware timer (time_us_64); samples are microseconds",
            "placements": "sram only",
            "toolchain": "Arm GNU Toolchain 14.3.Rel1 (GCC 14.3.1), -O2 (Release), built without picotool, UF2 made by bin2uf2.py",
            "sdk": "Pico SDK 2.3.1 (commit 079c6f39023649b154152db30f1d781e884879bc), board pico_w, USB CDC stdio",
            "pqc_library": "PQClean 'clean' portable C, commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f",
            "classical_library": "mbedTLS 3.6.6 (pico-sdk lib/mbedtls submodule), ECP_FIXED_POINT_OPTIM=1, ECDSA randomized",
            "firmware_binary_sha256": sha256(ROOT / "benchmarks/pico/build/pqc_bench.bin"),
            "source": "benchmarks/pico/src/main.c",
            "stack": "128 KiB static stack", "notes": [],
        },
    },
}
PROTOCOL = {"max_trials": 200, "min_trials": 5, "cap_seconds_per_operation": 20,
            "warmup": "one untimed call (the stack-measurement call) before timing",
            "message_bytes": 130, "rng": "seeded xoshiro256** (no entropy source in the timings)",
            "statistics": "median with distribution-free 95% CI (order statistics), as in benchmarks/pi-linux/stats_util.py"}

LONG_LOGS = {"esp32s3": "esp32s3_long.log", "stm32f446re": "stm32_long.log", "pico": "pico_long.log"}
LONG_HASH = {"esp32s3": ROOT / "benchmarks/esp32-s3/build/pqc_bench_esp32s3_long.bin",
             "stm32f446re": ROOT / "benchmarks/stm32/build/pqc_bench.bin",
             "pico": ROOT / "benchmarks/pico/build/pqc_bench.bin"}
LONG_PROTOCOL = dict(PROTOCOL, max_trials=1000, min_trials=10, cap_seconds_per_operation=60,
                     comment="same protocol as the Pi benchmarks (benchmarks/pi-linux)")

for dev, cfg in DEVICES.items():
    protocol = PROTOCOL
    if (MCU / LONG_LOGS[dev]).exists():          # long run: one log with every algorithm, final configuration
        cfg = dict(cfg, sources=[(LONG_LOGS[dev], PQC_FAMILIES | CLASSICAL_FAMILIES, "all rows (long run, Pi protocol, single log)")],
                   meta=dict(cfg["meta"], firmware_binary_sha256=sha256(LONG_HASH[dev]),
                             notes=cfg["meta"].get("notes", []) + ["long run: replaces the first-pass logs as the source of truth"]))
        protocol = LONG_PROTOCOL
    raw_rows, op_rows, sources, all_checks, sigs = [], [], [], [], {}
    boots, dropped = {}, []
    for fname, fams, why in cfg["sources"]:
        path = MCU / fname
        d = parse(path, fams, cfg["hz"])
        boots[fname] = d["boots_in_log"]
        sources.append({"file": fname, "sha256": sha256(path), "used_for": why, "boots_in_log": d["boots_in_log"],
                        "log_last_modified_utc": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds"),
                        "meta_lines": d["meta"]})
        all_checks += d["checks"]
        sigs.update({f"{k[0]}/{k[1]}": v for k, v in d["sigbytes"].items()})
        for (plc, fam, par, op), cyc in d["samples"].items():
            fam_out = FAMILY_NAME.get(fam, fam)
            for i, c in enumerate(cyc):
                us = c / cfg["hz"] * 1e6 if cfg["cycles"] else float(c)
                raw_rows.append([fam_out, par, op, i, f"{us:.3f}", plc, c if cfg["cycles"] else ""])
            total_s = sum(cyc) / cfg["hz"] if cfg["cycles"] else sum(cyc) / 1e6
            op_rows.append([fam_out, par, op, plc, len(cyc), d["nrep"][(plc, fam, par, op)], f"{total_s:.3f}", d["stack"][(plc, fam, par, op)]])
            if len(cyc) != d["nrep"][(plc, fam, par, op)]:
                dropped.append(f"{plc}/{par}/{op}: device reported {d['nrep'][(plc, fam, par, op)]}, log has {len(cyc)}")
    with open(OUT / f"{dev}_raw.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["family", "parameter_set", "operation", "trial", "time_us", "placement", "cycles"])
        w.writerows(raw_rows)
    with open(OUT / f"{dev}_oplog.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["family", "parameter_set", "operation", "placement", "n_trials", "n_reported_by_device", "timed_s", "peak_stack_bytes"])
        w.writerows(op_rows)
    meta = {"device": dev, "board": cfg["label"], "exported_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "protocol": protocol, "self_tests": all_checks, "samples_lost_on_serial_link": dropped, "signature_bytes_observed": sigs,
            "source_logs": sources, **cfg["meta"],
            "temperature_clock_throttle": "not logged: fixed clock, no thermal throttling mechanism, bare-metal or near bare-metal timing loop"}
    (OUT / f"{dev}_meta.json").write_text(json.dumps(meta, indent=2))
    ok = sum(1 for c in all_checks if c.endswith("ok"))
    print(f"{dev}: {len(raw_rows)} samples, {len(op_rows)} operations, {ok}/{len(all_checks)} self-tests ok -> {OUT}")

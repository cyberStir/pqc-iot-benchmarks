#!/usr/bin/env python3
"""
PQC primitive benchmark for Linux-based devices (Raspberry Pi 4, Pi Zero 2W) via liboqs-python.

Usage:
    python3 benchmark.py --device pi4
    python3 benchmark.py --device pi-zero-2w --trials 200

Writes benchmarks/results/<device>.csv in the schema defined in
benchmarks/common/results_schema.md. Also prints a summary table to stdout.
"""
import argparse
import csv
from pathlib import Path

import oqs

from stats_util import EXTRA_HEADER, extras, measure, note, show, write_artifacts

# Algorithm names as exposed by liboqs (FIPS names for the finalized ones; liboqs
# keeps "Falcon" since FN-DSA/FIPS 206 is still a draft as of Sep 2026).
KEM_ALGS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIG_ALGS = [
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH_DSA_PURE_SHA2_128S", "SLH_DSA_PURE_SHA2_128F",
    "SLH_DSA_PURE_SHA2_192S", "SLH_DSA_PURE_SHA2_256S",
    "Falcon-512", "Falcon-1024",
]

MESSAGE = b"PQC IoT benchmark test message - fixed length payload for signing" * 2


def bench_kem(name, n, rows, device, max_s):
    try:
        probe = oqs.KeyEncapsulation(name)
    except Exception as e:
        print(f"  [skip] {name}: not available ({e})")
        return

    def do_keygen():
        kem = oqs.KeyEncapsulation(name)
        kem.generate_keypair()
        kem.free()

    # encaps/sign time only the operation itself; the key is generated once outside the timed loop
    kem_e = oqs.KeyEncapsulation(name)
    pk_e = kem_e.generate_keypair()

    def do_encaps():
        kem_e.encap_secret(pk_e)

    kem2 = oqs.KeyEncapsulation(name)
    pk2 = kem2.generate_keypair()
    ct2, _ = kem2.encap_secret(pk2)

    def do_decaps():
        kem2.decap_secret(ct2)

    for op_name, fn in [("keygen", do_keygen), ("encaps", do_encaps), ("decaps", do_decaps)]:
        st = measure(fn, n, max_s, label=("ML-KEM", name, op_name))
        show(name, op_name, st)
        rows.append([device, "ML-KEM", name, op_name, "time_us", f"{st['median']:.2f}", "us", st["n"],
                     note(st)] + extras(st))
    kem2.free()
    kem_e.free()
    probe.free()


def bench_sig(name, n, rows, device, max_s):
    try:
        probe = oqs.Signature(name)
    except Exception as e:
        print(f"  [skip] {name}: not available ({e})")
        return

    family = "SLH-DSA" if "SLH" in name else ("ML-DSA" if "ML-DSA" in name else "FN-DSA")

    def do_keygen():
        sig = oqs.Signature(name)
        sig.generate_keypair()
        sig.free()

    sig2 = oqs.Signature(name)
    pk2 = sig2.generate_keypair()
    signature2 = sig2.sign(MESSAGE)

    def do_sign():
        sig2.sign(MESSAGE)

    def do_verify():
        sig2.verify(MESSAGE, signature2, pk2)

    ops = [("keygen", do_keygen), ("sign", do_sign), ("verify", do_verify)]
    for op_name, fn in ops:
        st = measure(fn, n, max_s, label=(family, name, op_name))
        show(name, op_name, st)
        rows.append([device, family, name, op_name, "time_us", f"{st['median']:.2f}", "us", st["n"],
                     note(st)] + extras(st))
    sig2.free()
    probe.free()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", required=True, choices=["pi4", "pi-zero-2w"])
    ap.add_argument("--trials", type=int, default=1000, help="max trials per operation")
    ap.add_argument("--max-seconds", type=float, default=60.0,
                    help="stop timing an operation after this many seconds (min 10 trials)")
    ap.add_argument("--out-dir", default=None, help="defaults to ../results relative to this script")
    args = ap.parse_args()

    out_dir = Path(args.out_dir) if args.out_dir else Path(__file__).resolve().parents[1] / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{args.device}.csv"

    print(f"liboqs version: {oqs.oqs_version()}")
    print(f"Device: {args.device}   Max trials per op: {args.trials} (<= {args.max_seconds:.0f}s each)\n")

    rows = []

    print("== KEMs (keygen / encaps / decaps) ==")
    for alg in KEM_ALGS:
        bench_kem(alg, args.trials, rows, args.device, args.max_seconds)

    print("\n== Signatures (keygen / sign / verify) ==")
    for alg in SIG_ALGS:
        bench_sig(alg, args.trials, rows, args.device, args.max_seconds)

    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["device", "algorithm", "parameter_set", "operation", "metric", "value", "unit", "n_trials", "notes"] + EXTRA_HEADER)
        w.writerows(rows)

    print(f"\nWrote {len(rows)} rows to {out_path}")
    write_artifacts(out_dir, args.device, "", args,
                    {"liboqs": oqs.oqs_version(), "liboqs_python": oqs.oqs_python_version()})


if __name__ == "__main__":
    main()

"""
Shared timing + statistics helpers for benchmark.py and classical.py.

measure() runs a warm-up, then times fn() up to n times, but stops early once
max_seconds have elapsed (after at least min_trials), so slow operations such as
SLH-DSA signing or RSA keygen don't take hours. summarize() returns the median
with a distribution-free 95% confidence interval (order statistics), plus mean,
sd, min, max, p5 and p95.
"""
import csv
import gc
import json
import math
import os
import platform
import resource
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

# Columns appended after the original 9-column schema (all in the row's `unit`).
EXTRA_HEADER = ["mean", "sd", "min", "max", "p5", "p95", "ci95_lo", "ci95_hi"]
NO_EXTRAS = [""] * len(EXTRA_HEADER)


def summarize(samples):
    s = sorted(samples)
    n = len(s)
    z = 1.96
    # 1-indexed ranks for a 95% CI of the median (clamped for small n)
    j = max(1, math.floor(n / 2 - z * math.sqrt(n) / 2))
    k = min(n, math.ceil(1 + n / 2 + z * math.sqrt(n) / 2))
    pct = lambda p: s[min(n - 1, max(0, math.ceil(p * n) - 1))]
    return {
        "n": n,
        "median": statistics.median(s),
        "mean": statistics.fmean(s),
        "sd": statistics.stdev(s) if n > 1 else 0.0,
        "min": s[0],
        "max": s[-1],
        "p5": pct(0.05),
        "p95": pct(0.95),
        "ci_lo": s[j - 1],
        "ci_hi": s[k - 1],
    }


RAW = []      # (family, name, op, trial, time_us)
OPLOG = []    # one dict per measured operation: conditions before/after


def _read(path):
    try:
        return Path(path).read_text().strip()
    except Exception:
        return ""


def _vcgencmd(*args):
    try:
        return subprocess.run(["vcgencmd", *args], capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        return ""


def snapshot():
    """Temperature, clock and throttle state right now."""
    temp = _read("/sys/class/thermal/thermal_zone0/temp")
    return {
        "temp_c": f"{int(temp) / 1000:.1f}" if temp.isdigit() else "",
        "cur_freq_khz": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"),
        "throttled": _vcgencmd("get_throttled").replace("throttled=", ""),
        "loadavg_1m": f"{os.getloadavg()[0]:.2f}" if hasattr(os, "getloadavg") else "",
    }


def measure(fn, n, max_seconds=60.0, min_trials=10, warmup=3, label=None):
    """Time fn() (in microseconds) up to n times; return summarize() dict.

    label=(family, name, op) records every raw sample and the conditions around the run.
    """
    t = time.perf_counter()
    fn()
    first = time.perf_counter() - t
    for _ in range(warmup - 1 if first < 0.5 else 0):
        fn()
    samples = []
    before = snapshot()
    ru0 = resource.getrusage(resource.RUSAGE_SELF)
    gc.collect()
    gc.disable()
    start = time.perf_counter()
    cpu0 = time.process_time()
    try:
        while len(samples) < n:
            t0 = time.perf_counter_ns()
            fn()
            t1 = time.perf_counter_ns()
            samples.append((t1 - t0) / 1000.0)
            if len(samples) >= min_trials and time.perf_counter() - start > max_seconds:
                break
    finally:
        gc.enable()
    wall = time.perf_counter() - start
    cpu = time.process_time() - cpu0
    ru1 = resource.getrusage(resource.RUSAGE_SELF)
    after = snapshot()
    st = summarize(samples)
    if label:
        fam, name, op = label
        RAW.extend((fam, name, op, i, f"{x:.3f}") for i, x in enumerate(samples))
        OPLOG.append({
            "family": fam, "parameter_set": name, "operation": op, "n_trials": len(samples),
            "wall_s": f"{wall:.3f}", "cpu_s": f"{cpu:.3f}", "cpu_over_wall": f"{cpu / wall:.3f}" if wall else "",
            "temp_before_c": before["temp_c"], "temp_after_c": after["temp_c"],
            "freq_before_khz": before["cur_freq_khz"], "freq_after_khz": after["cur_freq_khz"],
            "throttled_before": before["throttled"], "throttled_after": after["throttled"],
            "loadavg_1m": after["loadavg_1m"],
            "maxrss_kb": ru1.ru_maxrss,  # process high-water mark so far (not per-op)
            "minor_faults": ru1.ru_minflt - ru0.ru_minflt, "major_faults": ru1.ru_majflt - ru0.ru_majflt,
        })
    return st


def _cpuinfo():
    info = {}
    for line in _read("/proc/cpuinfo").splitlines():
        if ":" in line:
            k, v = [x.strip() for x in line.split(":", 1)]
            if k in ("Model", "Hardware", "Revision", "CPU part", "CPU implementer", "Features", "model name"):
                info.setdefault(k, v)
    return info


def _meminfo():
    out = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "SwapTotal", "MemAvailable"):
            out[k] = v.strip()
    return out


def write_artifacts(out_dir, device, prefix, args, extra_versions=None):
    """Write raw samples, per-op conditions and run metadata next to the summary CSV."""
    out_dir = Path(out_dir)
    stem = f"{device}_{prefix}" if prefix else device
    with open(out_dir / f"{stem}_raw.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["family", "parameter_set", "operation", "trial", "time_us"])
        w.writerows(RAW)
    if OPLOG:
        with open(out_dir / f"{stem}_oplog.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(OPLOG[0]))
            w.writeheader()
            w.writerows(OPLOG)
    cpu = "/sys/devices/system/cpu/cpu0/cpufreq/"
    meta = {
        "device": device,
        "finished_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "args": vars(args),
        "hostname": platform.node(),
        "kernel": platform.release(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "os_release": _read("/etc/os-release").splitlines()[:3],
        "cpuinfo": _cpuinfo(),
        "online_cpus": _read("/sys/devices/system/cpu/online"),
        "governor": _read(cpu + "scaling_governor"),
        "freq_min_khz": _read(cpu + "scaling_min_freq"),
        "freq_max_khz": _read(cpu + "scaling_max_freq"),
        "freq_cur_khz": _read(cpu + "scaling_cur_freq"),
        "meminfo": _meminfo(),
        "swaps": _read("/proc/swaps"),
        "firmware": _vcgencmd("version").splitlines()[:3],
        "throttled_at_end": _vcgencmd("get_throttled"),
        "versions": extra_versions or {},
    }
    with open(out_dir / f"{stem}_meta.json", "w") as f:
        json.dump(meta, f, indent=2)
    print(f"Wrote {len(RAW)} raw samples, {len(OPLOG)} op records, metadata -> {out_dir}/{stem}_*")


def extras(st):
    return [f"{st[k]:.2f}" for k in ("mean", "sd", "min", "max", "p5", "p95", "ci_lo", "ci_hi")]


def note(st):
    return f"min={st['min']:.1f}us max={st['max']:.1f}us sd={st['sd']:.1f}us"


def show(label, op, st):
    print(f"  {label:24s} {op:8s} median={st['median']:11.1f}us  "
          f"CI95=[{st['ci_lo']:.1f}, {st['ci_hi']:.1f}]  sd={st['sd']:9.1f}  (n={st['n']})")

# Raspberry Pi harness

Times ML-KEM, ML-DSA, Falcon and SLH-DSA through liboqs-python (`benchmark.py`), the classical
baseline through the `cryptography` package, which uses OpenSSL (`classical.py`), and the object
sizes (`sizes.py`). `stats_util.py` holds the timing loop and the statistics shared by both.

Results in this repository were produced on Raspberry Pi OS (64-bit, Debian 13, kernel 6.18.50) with
Python 3.13.5, liboqs 0.16.0, liboqs-python 0.16.1-dev, `cryptography` 50.0.2 and OpenSSL 3.5.7.

## Set-up

1. Pin the CPU clock so that timings are not affected by frequency scaling, on every run (the
   setting resets on reboot):
   `echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor`
2. Build liboqs 0.16.0 from source (`git clone --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git`)
   with CMake in Release mode and install it to a prefix such as `$HOME/_oqs`.
   - Raspberry Pi 4: default options with OpenSSL enabled (the library is linked to the system `libcrypto.so.3`).
   - Raspberry Pi Zero 2 W (512 MB): `-DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF`, several
     unused algorithm families disabled, and `cmake --build build --parallel 1` so the build does not
     run out of memory. This build uses liboqs's own hash and AES code, which differs from the
     Pi 4 build; the paper discusses the effect.
3. Install liboqs-python (version string 0.16.1-dev) and `cryptography` in a virtual environment.
   `export LD_LIBRARY_PATH=$HOME/_oqs/lib:$LD_LIBRARY_PATH` so Python finds the right liboqs.

## Run

Run inside `tmux` because the Pi Zero 2 W run takes a long time:

```bash
python benchmark.py --device pi4 --out-dir ../../results_v3        # or --device pi-zero-2w
python classical.py --device pi4 --out-dir ../../results_v3
python sizes.py --out ../../sizes.csv
```

Options: `--trials` (maximum trials per operation, default 1000) and `--max-seconds` (time cap per
operation, default 60; at least 10 trials are always run). Each run writes a summary CSV, every raw
sample (`*_raw.csv`), a per-operation record of temperature, clock and throttle state (`*_oplog.csv`)
and run metadata (`*_meta.json`).

SLH-DSA mechanism names in liboqs are `SLH_DSA_PURE_SHA2_128S`, `..._128F`, `..._192S` and `..._256S`.

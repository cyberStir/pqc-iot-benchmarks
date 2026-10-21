"""Capture the CSV stream a benchmark firmware prints on its serial port.

Usage (IDF python has pyserial):
    python mcu_capture.py COM14 ../results_mcu/esp32s3_raw.log [--baud 921600]
Stops when the firmware prints '#DONE'. Every received line is echoed progress-style and stored verbatim.
"""
import argparse
import sys
import time
from pathlib import Path

import serial


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port")
    ap.add_argument("out")
    ap.add_argument("--baud", type=int, default=921600)
    ap.add_argument("--timeout-min", type=float, default=90, help="give up after this many minutes")
    a = ap.parse_args()

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    ser = serial.Serial(a.port, a.baud, timeout=1)
    t0 = time.time()
    last_o = None
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        while True:
            if time.time() - t0 > a.timeout_min * 60:
                print("TIMEOUT", file=sys.stderr)
                break
            raw = ser.readline()
            if not raw:
                continue
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            f.write(line + "\n")
            f.flush()
            if line.startswith(("O,", "C,", "#META", "E,", "M,")):
                print(f"[{time.time() - t0:7.1f}s] {line}", flush=True)
            if line.startswith("#DONE"):
                break
    ser.close()


if __name__ == "__main__":
    main()

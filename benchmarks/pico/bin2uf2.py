"""Convert a raw RP2040 .bin (linked at 0x10000000) into a .uf2 for the BOOTSEL drive.

    python bin2uf2.py build/pqc_bench.bin build/pqc_bench.uf2

Used because the build runs with PICO_NO_PICOTOOL (no picotool on this laptop).
UF2 format: 512-byte blocks, 256 data bytes each, RP2040 family id 0xE48BFF56.
"""
import struct
import sys

BASE = 0x10000000
FAMILY_RP2040 = 0xE48BFF56

data = open(sys.argv[1], "rb").read()
data += b"\0" * (-len(data) % 256)
n = len(data) // 256
with open(sys.argv[2], "wb") as f:
    for i in range(n):
        chunk = data[i * 256:(i + 1) * 256]
        hdr = struct.pack("<IIIIIIII", 0x0A324655, 0x9E5D5157, 0x00002000, BASE + i * 256, 256, i, n, FAMILY_RP2040)
        f.write(hdr + chunk + b"\0" * (476 - 256) + struct.pack("<I", 0x0AB16F30))
print(f"{n} blocks, {n * 512} bytes -> {sys.argv[2]}")

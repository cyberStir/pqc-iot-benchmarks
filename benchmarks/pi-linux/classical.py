#!/usr/bin/env python3
"""
Classical baseline (RSA, ECDSA, Ed25519, ECDH, X25519) via `cryptography` (OpenSSL),
timed with the same method and CSV schema as benchmark.py.

Usage:
    pip install cryptography
    python classical.py --device pi4
    python classical.py --device pi-zero-2w

Writes <out-dir>/<device>_classical.csv (default ../results). Key/ciphertext/signature
sizes are included as rows with metric=size_bytes.

Operation mapping, to line up with the PQC KEM/signature rows:
  key exchange (ECDH/X25519): keygen; encaps = ephemeral keygen + derive; decaps = derive
  RSA-OAEP key transport:     keygen; encaps = encrypt;                  decaps = decrypt
  signatures:                 keygen; sign; verify
Timed operations exclude key generation unless stated (as in the fixed benchmark.py).
"""
import argparse
import csv
from pathlib import Path

from stats_util import EXTRA_HEADER, NO_EXTRAS, extras, measure, note, show, write_artifacts
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519

MESSAGE = b"PQC IoT benchmark test message - fixed length payload for signing" * 2
PUB_DER = dict(encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo)
PRIV_DER = dict(encoding=serialization.Encoding.DER, format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption())
PUB_RAW_X962 = dict(encoding=serialization.Encoding.X962, format=serialization.PublicFormat.UncompressedPoint)
PUB_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


class Out:
    def __init__(self, device, max_s):
        self.device, self.max_s, self.rows = device, max_s, []

    def time(self, family, name, op, fn, n):
        st = measure(fn, n, self.max_s, label=(family, name, op))
        show(name, op, st)
        self.rows.append([self.device, family, name, op, "time_us", f"{st['median']:.2f}", "us", st["n"],
                          note(st)] + extras(st))

    def size(self, family, name, item, value, note_=""):
        print(f"  {name:14s} {item:14s} {value:>6} bytes {note_}")
        self.rows.append([self.device, family, name, item, "size_bytes", value, "bytes", 1, note_] + NO_EXTRAS)


def bench_rsa(o, bits, n):
    name = f"RSA-{bits}"
    o.time("RSA", name, "keygen", lambda: rsa.generate_private_key(65537, bits), n)
    key = rsa.generate_private_key(65537, bits)
    pub = key.public_key()
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH)
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    sig = key.sign(MESSAGE, pss, hashes.SHA256())
    ct = pub.encrypt(b"\x00" * 32, oaep)
    o.time("RSA", name, "sign", lambda: key.sign(MESSAGE, pss, hashes.SHA256()), n)
    o.time("RSA", name, "verify", lambda: pub.verify(sig, MESSAGE, pss, hashes.SHA256()), n)
    o.time("RSA", name, "encaps", lambda: pub.encrypt(b"\x00" * 32, oaep), n)   # RSA-OAEP encrypt of a 32-byte secret
    o.time("RSA", name, "decaps", lambda: key.decrypt(ct, oaep), n)
    o.size("RSA", name, "public_key", len(pub.public_bytes(**PUB_DER)), "DER SubjectPublicKeyInfo")
    o.size("RSA", name, "secret_key", len(key.private_bytes(**PRIV_DER)), "DER PKCS#8")
    o.size("RSA", name, "signature", len(sig))
    o.size("RSA", name, "ciphertext", len(ct))


def bench_ecdsa(o, curve, name, n):
    o.time("ECDSA", name, "keygen", lambda: ec.generate_private_key(curve), n)
    key = ec.generate_private_key(curve)
    pub = key.public_key()
    algo = ec.ECDSA(hashes.SHA256() if curve.key_size == 256 else hashes.SHA384())
    sig = key.sign(MESSAGE, algo)
    o.time("ECDSA", name, "sign", lambda: key.sign(MESSAGE, algo), n)
    o.time("ECDSA", name, "verify", lambda: pub.verify(sig, MESSAGE, algo), n)
    maxsig = max(len(key.sign(MESSAGE, algo)) for _ in range(50))
    o.size("ECDSA", name, "public_key", len(pub.public_bytes(**PUB_RAW_X962)), "uncompressed point")
    o.size("ECDSA", name, "secret_key", (curve.key_size + 7) // 8, "raw scalar")
    o.size("ECDSA", name, "signature", maxsig, "DER, max over 50 sigs (variable length)")


def bench_ed25519(o, n):
    name = "Ed25519"
    o.time("EdDSA", name, "keygen", ed25519.Ed25519PrivateKey.generate, n)
    key = ed25519.Ed25519PrivateKey.generate()
    pub = key.public_key()
    sig = key.sign(MESSAGE)
    o.time("EdDSA", name, "sign", lambda: key.sign(MESSAGE), n)
    o.time("EdDSA", name, "verify", lambda: pub.verify(sig, MESSAGE), n)
    o.size("EdDSA", name, "public_key", len(pub.public_bytes(**PUB_RAW)))
    o.size("EdDSA", name, "secret_key", 32, "raw seed")
    o.size("EdDSA", name, "signature", len(sig))


def bench_ecdh(o, curve, name, n):
    gen = lambda: ec.generate_private_key(curve)
    o.time("ECDH", name, "keygen", gen, n)
    a, b = gen(), gen()
    peer = b.public_key()
    o.time("ECDH", name, "encaps", lambda: gen().exchange(ec.ECDH(), peer), n)  # ephemeral keygen + derive
    o.time("ECDH", name, "decaps", lambda: a.exchange(ec.ECDH(), peer), n)       # derive only
    o.size("ECDH", name, "public_key", len(peer.public_bytes(**PUB_RAW_X962)), "uncompressed point")
    o.size("ECDH", name, "secret_key", (curve.key_size + 7) // 8, "raw scalar")
    o.size("ECDH", name, "ciphertext", len(peer.public_bytes(**PUB_RAW_X962)), "= sender's ephemeral public key")


def bench_x25519(o, n):
    name = "X25519"
    gen = x25519.X25519PrivateKey.generate
    o.time("ECDH", name, "keygen", gen, n)
    a, b = gen(), gen()
    peer = b.public_key()
    o.time("ECDH", name, "encaps", lambda: gen().exchange(peer), n)
    o.time("ECDH", name, "decaps", lambda: a.exchange(peer), n)
    o.size("ECDH", name, "public_key", len(peer.public_bytes(**PUB_RAW)))
    o.size("ECDH", name, "secret_key", 32)
    o.size("ECDH", name, "ciphertext", 32, "= sender's ephemeral public key")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", required=True, choices=["pi4", "pi-zero-2w"])
    ap.add_argument("--trials", type=int, default=1000, help="max trials per operation")
    ap.add_argument("--max-seconds", type=float, default=60.0,
                    help="stop timing an operation after this many seconds (min 10 trials)")
    ap.add_argument("--out-dir", default=None)
    args = ap.parse_args()
    out_dir = Path(args.out_dir) if args.out_dir else Path(__file__).resolve().parents[1] / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{args.device}_classical.csv"

    import cryptography
    print(f"cryptography {cryptography.__version__}  Device: {args.device}  Trials: {args.trials}\n")
    o = Out(args.device, args.max_seconds)
    n = args.trials
    for bits in (2048, 3072):
        bench_rsa(o, bits, n)
    bench_ecdsa(o, ec.SECP256R1(), "ECDSA-P256", n)
    bench_ecdsa(o, ec.SECP384R1(), "ECDSA-P384", n)
    bench_ed25519(o, n)
    bench_ecdh(o, ec.SECP256R1(), "ECDH-P256", n)
    bench_ecdh(o, ec.SECP384R1(), "ECDH-P384", n)
    bench_x25519(o, n)

    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["device", "algorithm", "parameter_set", "operation", "metric", "value", "unit", "n_trials", "notes"] + EXTRA_HEADER)
        w.writerows(o.rows)
    print(f"\nWrote {len(o.rows)} rows to {out_path}")
    import ssl
    write_artifacts(out_dir, args.device, "classical", args,
                    {"cryptography": cryptography.__version__, "openssl": ssl.OPENSSL_VERSION})


if __name__ == "__main__":
    main()

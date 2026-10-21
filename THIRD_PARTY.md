# Third-party software

The repository does not contain third-party source code. Fetch the pinned versions with
`scripts/fetch_third_party.ps1` (PowerShell) or `scripts/fetch_third_party.sh` (bash); both
place them in `benchmarks/third_party/`, where the CMake files expect them.

| Component | Used for | Pinned version | Source |
|---|---|---|---|
| PQClean ("clean" portable C) | ML-KEM-768, ML-DSA-65, Falcon-512 and SPHINCS+-SHA2-128f-simple on the three microcontrollers | commit `0586a824fc0d49df0b6b6e9179d8d15d06d0974f` | https://github.com/PQClean/PQClean |
| Raspberry Pi Pico SDK | Pico build; its bundled mbedTLS 3.6.6 is also used by the STM32 build | 2.3.1, commit `079c6f39023649b154152db30f1d781e884879bc` (submodules `lib/mbedtls` at `0bebf8b8c7f07abe3571ded48a11aa907a1ffb20`, `lib/tinyusb` at `86ad6e56c1700e85f1c5678607a762cfe3aa2f47`) | https://github.com/raspberrypi/pico-sdk |
| ESP-IDF | ESP32-S3 build; bundles mbedTLS 4.1.0 (PSA API) | v6.1 | https://github.com/espressif/esp-idf |
| Arm GNU Toolchain | Pico and STM32 builds | 14.3.Rel1 (GCC 14.3.1) | https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads |
| Xtensa toolchain | ESP32-S3 build | crosstool-NG esp-15.2.0_20251204 (GCC 15.2.0) | bundled with ESP-IDF |
| liboqs | Raspberry Pi post-quantum algorithms | 0.16.0 | https://github.com/open-quantum-safe/liboqs |
| liboqs-python | Python bindings used by the Pi harness | 0.16.1-dev | https://github.com/open-quantum-safe/liboqs-python |
| `cryptography` and OpenSSL | Raspberry Pi classical baseline | `cryptography` 50.0.2 with OpenSSL 3.5.7 | https://pypi.org/project/cryptography/ |

Check each component's own license before redistributing it.

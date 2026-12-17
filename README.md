# PQC benchmarks for resource-constrained IoT devices

Code, raw measurements and analysis scripts for the paper *Post-Quantum Cryptography for
Resource-Constrained IoT: A Survey and Cross-Platform Benchmark of NIST-Standardized Algorithms*
(Biswas, Netam, Lohe, Wahengbam, Lanuwabang; NIELIT Deemed University, Kohima).

The benchmark measures ML-KEM, ML-DSA, Falcon (FN-DSA) and SLH-DSA, with a classical RSA and
elliptic-curve baseline, on five devices:

| Device | Core | Clock used | Software stack |
|---|---|---|---|
| Raspberry Pi 4 Model B | Cortex-A72 | 1.8 GHz | liboqs 0.16.0, OpenSSL 3.5.7 |
| Raspberry Pi Zero 2 W | Cortex-A53 | 1.0 GHz | liboqs 0.16.0, OpenSSL 3.5.7 |
| ESP32-S3 (N16R8) | Xtensa LX7 | 240 MHz | ESP-IDF 6.1, PQClean, mbedTLS 4.1.0 |
| STM32 Nucleo-F446RE | Cortex-M4F | 180 MHz | bare metal, PQClean, mbedTLS 3.6.6 |
| Raspberry Pi Pico WH | Cortex-M0+ (RP2040) | 133 MHz | Pico SDK 2.3.1, PQClean, mbedTLS 3.6.6 |

All devices run the same operations on the same 130-byte message under one protocol: up to 1000
timed trials per operation, stopping after 60 s once at least 10 trials are done, reporting the
median with a distribution-free 95 % confidence interval and the 5th to 95th percentile range.
The Raspberry Pis cover every parameter set. The microcontrollers cover one parameter set per
family: ML-KEM-768, ML-DSA-65, Falcon-512 and SPHINCS+-SHA2-128f-simple, plus X25519 and ECDSA P-256.

**Not measured:** energy (an attempt with a USB power meter was inconclusive and is not released)
and TLS handshakes. The firmware still contains the `LOOP_MODE` code from the energy attempt; it is
not used for any reported result.

## Headline results (median, ms)

| Operation | Pi 4 | Pi Zero 2 W | ESP32-S3 | STM32F446RE | Pico WH |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 encaps | 0.093 | 0.215 | 8.69 | 9.55 | 18.9 |
| ML-DSA-65 sign | 0.534 | 1.31 | 67.1 | 76.5 | 201 |
| ML-DSA-65 verify | 0.251 | 0.620 | 27.9 | 31.5 | 69.1 |
| Falcon-512 sign | 0.655 | 1.59 | 281 | 354 | 1,071 |
| Falcon-512 verify | 0.109 | 0.329 | 4.12 | 5.12 | 10.8 |
| SLH-DSA-128f sign | 56.1 | 126 | 3,091 | 2,615 | 16,273 |

The Pis run optimised library code and the microcontrollers run portable C, so cross-platform
ratios mix hardware and implementation effects. See the paper for the caveats. SLH-DSA-128f is FIPS
205 on the Pis and SPHINCS+ round 3.1 on the microcontrollers.

## Repository layout

```
benchmarks/
  pi-linux/        Python harness for the Raspberry Pis (see its README)
  esp32-s3/        ESP-IDF project (main/, pqclean_component/, sdkconfig.defaults)
  stm32/           bare-metal project (src/, toolchain.cmake)
  pico/            Pico SDK project (src/, bin2uf2.py)
  mcu_capture.py   records a firmware's serial CSV stream to a log
  third_party/     NOT included: fetch with scripts/fetch_third_party.ps1 (see THIRD_PARTY.md)
analysis/          scripts that turn raw results into tables, figures and the merged CSV
results_v3/        Raspberry Pi results: summary, per-trial raw samples, per-operation
                   condition logs (temperature, clock, throttling) and run metadata
results_mcu/       microcontroller logs (*_long.log), footprint files, summaries, and
                   export/ (raw samples, condition logs and metadata in the Pi layout)
results_all/       all_devices_results.csv: the merged results of all five devices (200 rows)
sizes.csv          key, ciphertext and signature sizes of the Pi algorithms
scripts/           helper scripts (fetching third-party sources)
```

`results_all/all_devices_results.csv` is the file the paper's numbers come from. The columns are
device, algorithm, operation, median, 95 % CI, p5, p95, mean, sd, min, max, trial count, cycles and
peak stack.

## Reproducing

**Analysis only (no hardware needed).** The scripts regenerate every table and figure from the
raw data. Python 3.10 or later with `numpy` and `matplotlib`:

```bash
pip install -r requirements.txt
python analysis/make_paper_outputs.py        # Raspberry Pi tables and figures
python analysis/make_esp32_outputs.py
python analysis/make_pico_outputs.py
python analysis/make_stm32_outputs.py
python analysis/make_cross_device_outputs.py # merged CSV and cross-device tables and figures
python analysis/export_mcu_raw.py            # raw samples in the Pi layout
```

Outputs go to `paper/tables` and `paper/figures`, created on first run. Regenerating the merged
CSV from the shipped data gives an identical file. To recompute the flash footprint from the
linked ELF files, set `ARM_NM` (arm-none-eabi-nm) or `ESP_NM` (xtensa-esp32s3-elf-nm); otherwise
the shipped footprint CSVs are used.

**Raspberry Pis.** See `benchmarks/pi-linux/README.md`.

**Microcontrollers.** Fetch the third-party sources first (`scripts/fetch_third_party.ps1`).

- ESP32-S3: ESP-IDF 6.1. From `benchmarks/esp32-s3`: `idf.py -DLOOP_MODE=OFF -DONLY_CLASSICAL=OFF build`, flash with `idf.py -p <port> flash`.
- Pico WH: Arm GNU Toolchain 14.3.Rel1, CMake and Ninja. From `benchmarks/pico`: `cmake -G Ninja -B build -DPICO_NO_PICOTOOL=1 -DPICO_COMPILER=pico_arm_cortex_m0plus_gcc`, `cmake --build build`, then `python bin2uf2.py build/pqc_bench.bin build/pqc_bench.uf2` and copy the UF2 to the board in BOOTSEL mode.
- STM32F446RE: Arm GNU Toolchain 14.3.Rel1. From `benchmarks/stm32`: `cmake -G Ninja -B build`, `cmake --build build`, then copy `build/pqc_bench.bin` to the Nucleo's drive.
- Capture the serial stream until the firmware prints `#DONE`:
  `python benchmarks/mcu_capture.py <port> results_mcu/<device>_long.log --baud <rate>`
  (ESP32-S3 921600, STM32 460800; the Pico uses USB CDC). Then run the analysis scripts above.

Build output differs slightly from run to run because code layout in flash changes timing by 1 to
4 %. The firmware binary hashes and the log hashes of the reported runs are in
`results_mcu/export/*_meta.json`.

## Known limitations

One board per device class and one run per board; portable C on the microcontrollers (no
assembly or hardware accelerators); the two Pi liboqs builds differ in hash backend (OpenSSL on the
Pi 4, liboqs's own code on the Pi Zero 2 W); Python call overhead is included in the Pi timings;
SLH-DSA-128f is two related schemes across the Pis and the microcontrollers. Details are in the
paper.

## Citing

See `CITATION.cff`. A DOI and the final reference will be added after publication.

## License

- **Code** (`benchmarks/`, `analysis/`, `scripts/`): MIT License, see `LICENSE`.
- **Data** (`results_all/`, `results_v3/`, `results_mcu/`, `sizes.csv`): Creative Commons Attribution 4.0
  International (CC BY 4.0), see `LICENSE-DATA`. If you use the data, please cite the paper (see
  `CITATION.cff`) and link to this repository.

The third-party sources (PQClean, Pico SDK, mbedTLS), which the fetch scripts download and which are
not part of this repository, keep their own licenses; see `THIRD_PARTY.md`.

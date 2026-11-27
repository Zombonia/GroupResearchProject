# Argon2 — CS 4379H Group Research Project (Fall 2026)

**Team:** Caleb Tyler, Matthew Tidwell, Brendan O'Mara  
**Course:** CS 4379H Cryptography, Texas State University, Dr. Heena Rathore

**Research Paper:** [Argon2: New Generation of Memory-Hard Functions for Password Hashing and Other Applications](https://doi.org/10.1109/EuroSP.2016.31)

This project consists of two complementary research contributions. Expand either section below to view its documentation.

| Project Component | Description |
|---|---|
| Python Implementation and Reproducibility Study | Implementation of Argon2 from scratch and reproduction of the original paper's findings |
| Argon2 Optimizer and Follow-up Research | Experimental investigation of cryptographic combinations, CPU/GPU performance asymmetry, and hardware-aware parameter optimization |

[Download Windows Optimizer](https://github.com/EG156/argon2-cs4379h/releases/tag/v4.4.0) · [Team AI Audit](AI_AUDIT.md)

---

<details>
<summary><strong>1. Python Implementation and Reproducibility Study</strong></summary>

# Argon2 from scratch: CS 4379H Group Project (Fall 2026)

A readable, pure-Python implementation of the Argon2 password-hashing function
(Argon2d, Argon2i, Argon2id, version 1.3), verified against the official
RFC 9106 test vectors and the reference C implementation, plus four
experiments that reproduce the main claims of the Argon2 paper.

**Paper:** A. Biryukov, D. Dinu, D. Khovratovich, "Argon2: New Generation of
Memory-Hard Functions for Password Hashing and Other Applications," IEEE
EuroS&P 2016. DOI [10.1109/EuroSP.2016.31](https://doi.org/10.1109/EuroSP.2016.31)

**Team:** Caleb Tyler, Matthew Tidwell, Brendan O'Mara
**Course:** CS 4379H Cryptography, Texas State University, Dr. Heena Rathore

> This is a teaching implementation. It is far slower than the C
> library and must not be used to protect real passwords. Use
> [argon2-cffi](https://pypi.org/project/argon2-cffi/) for that.

---

## Repository layout

| File | What it is |
|---|---|
| `argon2_impl.py` | The Argon2 implementation (H0, H', G, indexing, memory filling) |
| `test_argon2.py` | Test suite: RFC vectors, H0, intermediate blocks, 60 random cases vs argon2-cffi |
| `experiments.py` | Regenerates every CSV and chart in `results/` with one command |
| `demo.py` | Live demo for the presentation: correctness, brute-force race, memory use, side channel, tradeoff attack, password storage, charts |
| `results/*.csv` | Raw experiment data |
| `results/figures/*.png` | Charts used in the slides |
| `CODE_GUIDE.md` | Function-by-function map to the paper and RFC 9106 sections |
| `AI_AUDIT.md` | Log of every AI output we relied on and how we checked it |
| `requirements.txt` | Python dependencies |

---

## Clone, install, run

Requires **Python 3.9 or newer** and git. Tested on Windows 11 and macOS.

### 1. Clone

```bash
git clone https://github.com/TidwellMatt/argon2-cs4379h.git
cd argon2-cs4379h
```

### 2. Create a virtual environment and install dependencies

**Windows (PowerShell):**
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
If PowerShell blocks the activate script, run
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use
`.venv\Scripts\activate.bat` from Command Prompt.

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

There is nothing to compile: "build" is just the `pip install` step.

### 3. Run

| Command | What it does | Time |
|---|---|---|
| `python test_argon2.py` | Runs all tests, prints PASS per test | ~5 s |
| `python -m pytest -q` | Same tests through pytest | ~5 s |
| `python demo.py` | Live demo menu (7 sections, pick one or run all) | ~15 s total |
| `python demo.py all` | Every demo section in order, Enter between steps | ~15 s + talking |
| `python demo.py 2` | Only section 2 (any number 1-7) | seconds |
| `python demo.py all --no-pause --no-charts` | Non-interactive run, for checking | ~12 s |
| `python experiments.py` | Regenerates `results/*.csv` and `results/figures/*.png` | ~30 s |
| `python experiments.py --quick` | Smaller sizes, for a fast check | ~10 s |
| `python argon2_impl.py` | One-line smoke test | <1 s |

(On macOS use `python3` if `python` is not found.)

---

## What works

- **Correctness.** Our output is byte-for-byte identical to the standard:
  - all three RFC 9106 test vectors (Argon2d, Argon2i, Argon2id) pass;
  - the H0 digest and the memory contents after passes 0, 1, 2 match the
    values printed in RFC 9106 Section 5.1;
  - 60 seeded random parameter sets (all three types, 1 to 4 lanes, 1 to 4
    passes, tag lengths 4 to 128 bytes) match argon2-cffi exactly.
- **Experiment 1: cost scaling** (`exp1_*.csv`, `exp1_*.png`). Hashing time and
  peak memory both grow linearly with m (a 256 MiB setting used 256 MiB of
  RAM); time grows linearly with the number of passes t; more lanes p cut the
  time while there are free CPU cores.
- **Experiment 2: per-guess cost** (`exp2_per_guess.*`). At OWASP-recommended
  settings, one PBKDF2 guess needs well under 1 KiB of memory and one bcrypt
  guess about 4 KiB, while one Argon2id guess needs 19 MiB. In 24 GiB of GPU
  memory that is roughly 6.3 million bcrypt guesses in parallel versus about
  1,300 Argon2id guesses (memory-only arithmetic, not a GPU measurement).
- **Experiment 3: exact work** (`exp3_g_calls.csv`). Our implementation makes
  exactly t·m − 2 calls to the compression function G for Argon2d, plus 2 per
  address block for Argon2i/Argon2id, as the specification implies.
- **Experiment 4: tradeoff attack** (`exp4_tradeoff.*`). We simulate an attacker
  who keeps only a fraction α of the memory of 1-pass Argon2d (16,384 blocks)
  and recomputes the rest, and measure the computation penalty C(α) and
  latency penalty D(α) defined in Section II of the paper.

  | α | 1/2 | 1/3 | 1/4 | 1/5 | 1/6 | 1/7 |
  |---|---|---|---|---|---|---|
  | Our best attacker, C(α) | 1.44 | 4.19 | 31.9 | 1,412 | 2.1·10⁵ | 3.2·10⁸ |
  | Paper Table I (ranking attack), C(α) | 1.5 | 4 | 20.2 | 344 | 4,660 | 2¹⁸ |

  Our simpler attacker matches the paper at α = 1/2 and 1/3. Below that it
  pays a larger penalty than the paper's ranking attack, which is expected:
  the paper's attacker is smarter, so the paper's numbers are the tighter
  (lower) cost for an attacker. Both show the same trend: saving memory gets
  very expensive very quickly, which is the paper's main security claim.

## What doesn't work / limitations

- **Speed.** Pure Python is roughly 25 to 150 times slower than the C library
  (see `python demo.py 1` timings). Fine for learning and for small test sizes, not for
  production.
- **No real parallelism in our implementation.** Lanes are computed one after
  another. The lane-scaling result in Experiment 1 uses argon2-cffi, which
  does use threads.
- **No encoded-string format.** `argon2_impl.py` returns raw tag bytes; it does
  not produce or parse `$argon2id$v=19$...` strings. The demo uses argon2-cffi's
  `PasswordHasher` to show that part.
- **Not the paper's exact ranking attack.** Experiment 4 uses a simpler
  "hybrid" attacker (some evenly spaced blocks, the rest the most-referenced
  blocks), so it does not reproduce Table I below α = 1/3. Only 1-pass Argon2d
  is attacked; we did not attack Argon2i.
- **Timing numbers depend on the machine.** Experiments 1 and 2 measure wall
  time, so your numbers will differ from ours; the shapes (linear in m and t)
  should not. Experiments 3 and 4 are deterministic and reproduce exactly.
- **Peak-memory measurement is OS-specific.** We use psutil on Windows,
  `ru_maxrss` (bytes) on macOS, and `VmHWM` on Linux.

---

## Reproducing our results

All data in `results/` was produced by `python experiments.py` with the code in
this repository. Experiments 3 and 4 use fixed inputs and give identical
numbers on every run. Experiments 1 and 2 measure time, so expect different
absolute numbers but the same trends. The test suite uses a fixed random seed
(4379), so it checks the same 60 cases every run.

---

## References

Both references below were checked by hand: the DOI links resolve to the
paper named, and RFC 9106 itself cites both papers with the same DOIs.

**Prior work that Argon2 builds on**

C. Percival, "Stronger Key Derivation via Sequential Memory-Hard Functions,"
presented at BSDCan 2009, Ottawa, May 2009.
<https://www.tarsnap.com/scrypt/scrypt.pdf>
Introduces memory-hard functions and scrypt; Argon2's paper cites scrypt as
the earlier memory-hard password hash it improves on.

**Later work that builds on Argon2**

J. Alwen and J. Blocki, "Efficiently Computing Data-Independent Memory-Hard
Functions," in *Advances in Cryptology: CRYPTO 2016*, LNCS vol. 9815,
pp. 241-271, Springer, 2016. DOI
[10.1007/978-3-662-53008-5_9](https://doi.org/10.1007/978-3-662-53008-5_9).
Preprint: <https://eprint.iacr.org/2016/115>
Gives an attack showing Argon2i (the data-independent variant) can be computed
with less memory-time cost than intended. This line of work is one reason
RFC 9106 recommends Argon2id rather than Argon2i.

**Specification used for byte-level details**

A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, "Argon2 Memory-Hard
Function for Password Hashing and Proof-of-Work Applications," RFC 9106,
September 2021. <https://www.rfc-editor.org/rfc/rfc9106>

---

## AI use

Our professor approved AI assistance on this project. Every AI output we relied
on (code, claims, citations) is logged in [`AI_AUDIT.md`](AI_AUDIT.md) with how
we checked it, including the mistakes we caught.

</details>

---

<details>
<summary><strong>2. Argon2 Optimizer and Follow-up Research</strong></summary>

# Empirical Hardware-Aware Argon2id Parameter Optimizer

**Contributor:** Caleb Tyler  
**Version:** 4.4  
**Course:** CS 4379H Cryptography, Texas State University

The follow-up research investigates ways to improve the practical balance between Argon2's authentication performance, resource consumption and resistance to GPU-based password guessing.

The final contribution is a hardware-aware Argon2id parameter optimization tool that combines local CPU benchmarking with reusable empirical GPU profiles and user-defined resource constraints.

## Windows desktop download

- [Argon2 Optimizer v4.4.0 — Windows pre-release](https://github.com/EG156/argon2-cs4379h/releases/tag/v4.4.0)
- [Download Argon2Optimizer.exe](https://github.com/EG156/argon2-cs4379h/releases/download/v4.4.0/Argon2Optimizer.exe)

The Windows executable is standalone. Normal optimization does not require a separate Python or Hashcat installation. GPU profile generation requires compatible GPU drivers and runtime support.

## Research objectives

The follow-up experiments investigate three primary questions:

1. Can combining Argon2 with additional cryptographic algorithms improve the measured performance tradeoff compared with optimized standalone Argon2?
2. Can different Argon2 parameter configurations increase the relative computational cost for GPU-based attackers while maintaining acceptable CPU authentication latency?
3. Can reusable GPU benchmark data guide local parameter optimization without requiring every user to perform extensive GPU benchmarking?

## Implementation

Although the optimizer is written in Python, CPU hashing benchmarks use the compiled C implementation of Argon2 through `argon2-cffi`.

The optimizer does not use the slower educational pure-Python implementation described in the first section of this README.

| Component | Implementation |
|---|---|
| Educational Argon2 implementation | Pure Python |
| Optimizer CPU hashing | Compiled C through argon2-cffi |
| GPU benchmarking | Hashcat 8.0.0 |
| Parameter optimization | Python |
| Desktop graphical interface | Python |
| GPU benchmark database | Reusable JSON profiles |

This separation allows the educational implementation to demonstrate Argon2's internal operations while the optimizer measures practical authentication performance.

## Repository layout

| Directory or file | Description |
|---|---|
| [Argon2_Optimizer/](Argon2_Optimizer/) | Final optimizer source code, tests and build tools |
| [Argon2_Optimizer/optimizer.py](Argon2_Optimizer/optimizer.py) | Local CPU benchmarking and parameter selection |
| [Argon2_Optimizer/desktop.py](Argon2_Optimizer/desktop.py) | Desktop graphical interface |
| [Argon2_Optimizer/gpu_profile_builder.py](Argon2_Optimizer/gpu_profile_builder.py) | GPU benchmark profile generation |
| [Argon2_Optimizer/profiles/](Argon2_Optimizer/profiles/) | Reusable GPU benchmark database |
| [Argon2_Optimizer/validation/](Argon2_Optimizer/validation/) | Profile provenance and optimization validation |
| [Previous_Experiments/](Previous_Experiments/) | Previous experiments, source code and available raw measurements |
| [Optimizer_Validation/](Optimizer_Validation/) | Desktop and laptop validation results |
| [AI_AUDIT.md](AI_AUDIT.md) | Consolidated team AI verification log |

## Previous experiments

The optimizer was developed following a series of experiments investigating Argon2 and possible improvements to its practical usage.

| Experiment | Research focus |
|---|---|
| [4B](Previous_Experiments/Experiment_4B/) | Extended time-memory tradeoff investigation |
| [5](Previous_Experiments/Experiment_5/) | Initial Argon2 and KDF combinations |
| [5B](Previous_Experiments/Experiment_5B/) | Expanded comparisons across Argon2 variants |
| [5C](Previous_Experiments/Experiment_5C/) | Additional cipher-based combinations |
| [5D](Previous_Experiments/Experiment_5D/) | Parallelism and resource-aware comparisons |
| [5E](Previous_Experiments/Experiment_5E/) | Expanded hybrid screening with revised latency constraints |
| [5F](Previous_Experiments/Experiment_5F/) | Preliminary development leading to Experiment 7 |
| [6](Previous_Experiments/Experiment_6/) | GPU benchmarking and baseline performance |
| [7](Previous_Experiments/Experiment_7/) | Full-cost cryptographic stacking and repeated verification |
| [8](Previous_Experiments/Experiment_8/) | CPU/GPU performance asymmetry and parameter optimization |

Available experimental source code, documentation, raw measurements and negative results are preserved in the repository. Some earlier experiment datasets are incomplete; see the previous experiments README and recovery documentation.

## Experiment 7 — Cryptographic stacking

Experiment 7 investigated whether adding additional cryptographic stages to Argon2 could improve the measured CPU performance tradeoff.

The experiment included multiple KDFs and cryptographic constructions, including Balloon, yescrypt, Lyra2, Catena and AES-based stages.

### Experimental scale

| Stage | Configurations | Recorded measurements |
|---|---:|---:|
| Full screening | 1,530 | 6,120 |
| Confirmation | 47 | 987 |
| 500-round result verification | 29 | 29,000 |

The final verification compared ten hybrid configurations against nineteen standalone controls.

### Final findings

| Configuration | Latency-throughput product |
|---|---:|
| Best standalone Argon2 configuration | 1.657899 |
| Best hybrid configuration | 1.870736 |

Lower values were preferable under the experiment's comparison metric.

No tested hybrid outperformed the strongest standalone Argon2 configuration in the final verification.

Although some configurations appeared promising during preliminary screening, repeated measurements did not establish an advantage over tuned standalone Argon2.

These results motivated the transition from cryptographic stacking to optimizing the existing Argon2 algorithm's parameters.

The comparison metric represents a CPU performance tradeoff, not a direct measurement of cryptographic security or end-to-end GPU resistance.

## Experiment 8 — CPU/GPU performance asymmetry

Experiment 8 investigated whether Argon2 parameter choices could produce more favorable performance differences between defender CPUs and attacker GPUs.

### Experimental hardware

| Component | Hardware |
|---|---|
| Defender CPU | AMD Ryzen 9 7900X |
| Attacker GPU | NVIDIA RTX 4090 |

### Experimental scale

| Stage | Configurations | CPU and GPU measurements |
|---|---:|---:|
| Pilot | 23 | 92 |
| Full screening | 579 | 2,316 |
| Confirmation | 15 | 600 |

The experiment evaluated memory cost, iteration count, parallelism and Argon2 variant.

### Example confirmed result

| Metric | RFC low-memory reference | Alternative configuration |
|---|---:|---:|
| Variant | Argon2id | Argon2id |
| Memory | 64 MiB | 64 MiB |
| Iterations | 3 | 4 |
| Parallelism | 4 | 8 |
| CPU latency | 31.50 ms | 29.96 ms |
| GPU throughput | 1,391.5 H/s | 1,014 H/s |
| CPU consumption | 125.00 ms | 179.69 ms |
| Concurrent CPU throughput | 53.46 H/s | 41.11 H/s |

The alternative configuration produced approximately 4.9% lower authentication latency and 27.1% lower measured GPU throughput on the tested hardware.

However, it also increased CPU consumption and reduced concurrent authentication throughput. Therefore, the configuration is not a universally superior replacement for the reference settings.

This illustrates why parameter optimization should account for the defender's hardware and application-specific resource constraints.

## Final research contribution

The Argon2 Parameter Optimizer applies the experimental findings through a reusable hardware-aware optimization framework.

Instead of requiring every user to benchmark GPU performance independently, the optimizer combines:

- Local CPU benchmark measurements.
- Previously collected GPU benchmark profiles.
- User-defined authentication latency limits.
- Memory and parallelism constraints.
- Optional CPU and throughput constraints.
- Multiple optimization objectives.
- Repeated measurements of promising configurations.

The bundled RTX 4090 profile contains measurements for 579 Argon2 configurations, including 193 Argon2id configurations.

Confirmation measurements are used in place of screening measurements for the 15 configurations that received additional testing.

Users can generate additional GPU profiles when compatible hardware is available.

## Optimization modes

| Mode | Objective |
|---|---|
| Maximum Defense | Minimize stored attacker GPU throughput while satisfying defender constraints |
| Balanced | Balance defender authentication latency and attacker GPU throughput |
| Responsiveness | Prioritize authentication latency while satisfying the specified GPU throughput target |
| Resource Efficiency | Prioritize efficient defender resource usage under the specified constraints |
| Comprehensive | Evaluate feasible configurations and report performance tradeoffs |

## Guided parameter selection

In maximum-defense mode, the optimizer prioritizes configurations using stored GPU throughput measurements.

Configurations are filtered according to the selected security policy, available hardware profiles and resource constraints.

The optimizer benchmarks the remaining candidates locally, starting with the candidates that have the lowest stored attacker GPU throughput, and confirms a feasible recommendation.

This approach can reduce the number of local benchmarks required compared with exhaustively testing every eligible configuration.

Other optimization modes evaluate candidates according to their respective objectives.

### Historical replay validation

| Metric | Result |
|---|---:|
| Historical scenarios | 80 |
| Matching guided and exhaustive outcomes | 80 |
| Exhaustive candidate checks | 2,164 |
| Guided candidate checks | 823 |
| Reduction in candidate checks | 61.97% |

These results demonstrate the candidate-check reduction within the historical replay dataset. They do not establish an equivalent runtime improvement or independent superiority over other optimization tools.

## Hardware-specific validation

The optimizer was tested on two separate Windows computers using the same stored RTX 4090 attacker profile.

| Metric | Desktop | Laptop |
|---|---:|---:|
| Recommended memory | 128 MiB | 64 MiB |
| Recommended iterations | 6 | 6 |
| Recommended parallelism | 8 | 8 |
| Median authentication latency | 88.52 ms | 82.82 ms |
| Stored GPU throughput | 341 H/s | 701 H/s |
| Candidates tested | 17 of 49 | 32 of 49 |

The differing recommendations demonstrate that the optimizer can adapt to different defender hardware while reusing the same attacker profile.

These are individual maximum-defense validation runs rather than a comprehensive comparison of all possible hardware.

All five optimization modes were also tested on the desktop, with separate recommendation and benchmark outputs.

## GPU profile generation

The desktop application supports optional generation of additional GPU benchmark profiles.

Features include:

- Automatic compatible backend selection.
- GPU device identification and validation.
- Benchmark progress reporting.
- Temperature and utilization safeguards.
- Pause and resume functionality.
- Persistent measurement checkpoints.
- Reusable GPU benchmark profiles.

GPU collection was tested on the RTX 4090 desktop. A corrected laptop device-detection implementation also successfully recorded an RTX 3070 Laptop GPU measurement.

The laptop validation contains a partial GPU collection checkpoint, not a complete additional GPU profile.

## Running from source

Clone the integrated group repository:

```bash
git clone https://github.com/Zombonia/GroupResearchProject.git
cd GroupResearchProject/Argon2_Optimizer
```

### Windows

Run the following files in order:

1. `setup_windows.bat`
2. `Launch_GUI.bat`

Alternatively, install the required dependencies and launch the desktop application using Python:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe desktop.py
```

### Build the standalone executable

Run:

```text
Build_Windows_EXE.bat
```

See the desktop documentation for detailed build requirements, dependencies and platform-specific instructions.

## Limitations

- Optimization is limited to the available measured parameter configurations and GPU profiles.
- GPU benchmark results are hardware-specific and may change with drivers, software versions and hardware generations.
- CPU benchmark measurements can vary with system load, temperature and background processes.
- Stored GPU throughput is not a guaranteed upper bound on an attacker's capabilities.
- Recommended parameters do not constitute a proof of cryptographic security.
- Historical replay validation is not an independent live performance comparison.
- The optimizer does not modify the underlying Argon2 cryptographic algorithm.
- Related parameter-selection tools and methods exist; universal research novelty has not been established.
- Some earlier experimental datasets are incomplete.
- The standalone executable has been tested on Windows. Linux and macOS compatibility remains unverified.
- The unsigned executable and bundled Hashcat engine may trigger antivirus warnings. Such warnings have not been established to be harmless false positives. Do not disable antivirus protection.

## Further documentation

- [Optimizer technical documentation](Argon2_Optimizer/README.md)
- [Desktop application documentation](Argon2_Optimizer/DESKTOP_README.md)
- [Previous experiments and results](Previous_Experiments/README.md)
- [Optimizer validation results](Optimizer_Validation/README.md)
- [Third-party license notices](Argon2_Optimizer/third_party_notices/)
- [Team AI audit and lessons learned](AI_AUDIT.md)

## References and related work

- Biryukov, Dinu and Khovratovich. Argon2: New Generation of Memory-Hard Functions for Password Hashing and Other Applications. IEEE EuroS&P 2016. https://doi.org/10.1109/EuroSP.2016.31
- RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications. https://www.rfc-editor.org/rfc/rfc9106
- argon2-cffi: https://github.com/hynek/argon2-cffi
- Hashcat: https://hashcat.net/hashcat/
- Cryptsetup: https://gitlab.com/cryptsetup/cryptsetup
- Multifactor KDF parameter-selection methodology: https://multifactor.com/blog/kdf-parameter-selection-part-1

## AI use

AI assistance was used for experimental design, code generation, troubleshooting, analysis and documentation.

The experiments and Windows application were tested on physical hardware. Benchmark outputs, known failures, verification procedures and limitations are documented in the repository.

AI-generated claims and consequential development failures are recorded in the consolidated [AI_AUDIT.md](AI_AUDIT.md).

</details>

---

## Project documentation

- [Consolidated AI Audit](AI_AUDIT.md)
- [Original Argon2 Implementation Code Guide](CODE_GUIDE.md)
- [Optimizer Documentation](Argon2_Optimizer/README.md)
- [Previous Experiments](Previous_Experiments/)
- [Optimizer Validation](Optimizer_Validation/)
- [Download Windows Optimizer v4.4](https://github.com/EG156/argon2-cs4379h/releases/tag/v4.4.0)

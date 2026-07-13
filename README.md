# OpenMP Assignment

## Introduction

This project is an academic implementation of a password hash auditing program
for CSE 4211: Parallel and Distributed Processing. The program evaluates
serial and OpenMP-based parallel approaches for recovering a plaintext password
from a given MD5 or SHA1 hash.

The implementation contains two search strategies:

1. **Dictionary attack**: searches candidate passwords from `data/wordlist.txt`.
2. **Brute-force attack**: enumerates all candidate strings within a selected
   length range and character set.

Both strategies are implemented in serial and parallel forms so that execution
time, speedup, efficiency, and hashing throughput can be compared under
controlled experimental conditions. The MD5 and SHA1 routines were implemented
directly from their algorithm specifications, RFC 1321 and RFC 3174,
respectively. No external cryptographic or password-cracking libraries are used.

## OpenMP Design

The parallel sections use OpenMP directives to distribute independent candidate
checks across multiple threads.

- `#pragma omp parallel for schedule(static) reduction(+:tried_total)`
  distributes candidate indices across threads and combines each thread's local
  count into a single total.
- `#pragma omp critical(...)` protects shared result state, including the
  `found` flag and `found_password` buffer, so that only one thread records the
  recovered password.

This design allows the program to compare a sequential search model with a
parallel search model while preserving correctness of shared state updates.

## Project Structure

```text
parallelaudit/
|-- src/
|   |-- main.c                  CLI driver
|   |-- common.c/.h             Shared hash comparison utilities
|   |-- dictionary.c/.h         Dictionary attack, serial and parallel
|   |-- bruteforce.c/.h         Brute-force attack, serial and parallel
|   |-- timer.c/.h              Benchmark table and speedup graph
|   |-- test_md5.c              MD5 correctness tests
|   |-- test_sha1.c             SHA1 correctness tests
|   `-- crypto/
|       |-- md5.c/.h            MD5 implementation
|       `-- sha1.c/.h           SHA1 implementation
|-- data/
|   `-- wordlist.txt            100k entry public passwordlist
|-- scripts/
|   `-- benchmark.py            Automated benchmark runner
|-- notebooks/
|   `-- benchmark_eda.ipynb     Benchmark EDA notebook
|-- Makefile
`-- README.md
```


## Build Instructions

The project requires GCC or Clang with OpenMP support.

```bash
make            # builds ./parallelaudit
make test       # runs MD5 and SHA1 correctness tests
make clean      # removes generated binaries and object files
```

On Windows, the recommended environment is the MSYS2 MinGW64 shell. Ensure that
`mingw-w64-x86_64-gcc` is installed, since it provides GCC with OpenMP support.

## Execution

Run the compiled program with:

```bash
./parallelaudit.exe
```

The program interactively requests the following inputs:

1. A target hash, or a plaintext value from which a target hash is generated.
2. The hash algorithm, either MD5 or SHA1.
3. The number of OpenMP threads for the parallel executions.
4. A brute-force character set and password length range if the dictionary
   attack does not find the password.
5. An optional benchmark sweep using 1, 2, 4, and 8 threads for the successful
   attack stage.

For brute-force execution, the minimum and maximum password lengths are
inclusive. For example, the range `4..6` tests candidates of length 4, 5, and 6.
This avoids unnecessary enumeration of shorter candidates when they are known to
be irrelevant.

## Benchmarking Methodology

The project is intended to support an empirical comparison between serial and
parallel password search. Meaningful benchmark results require a workload large
enough to reduce timing noise.

- Serial and parallel implementations use the same wall-clock timing method.
- Benchmark sweeps perform one warm-up run and report the median of five
  measured runs.
- Workloads should run for at least one second when possible.
- Controlled scaling tests should use a missing target hash so that every thread
  configuration evaluates the same number of candidates.
- Reported metrics include elapsed time, speedup, efficiency, and hashes per
  second.

The included `data/wordlist.txt` is intentionally small and is suitable for
correctness testing. For realistic benchmarking, it should be replaced with a
larger public wordlist containing hundreds of thousands of candidate passwords.
Such data should be used only for authorized testing against self-generated
hashes.

## Key Thread-Level Findings

The following observations are from the benchmark run stored in
`benchmarks/sweep_results_20260713_010225.csv`.

Benchmark coverage:

| Category | Cases with sweep data | Timed out |
|---|---:|---:|
| Generated brute force | 19 | 6 |
| Wordlist dictionary | 50 | 0 |
| Total | 69 | 6 |

Timed-out generated cases: `alpha_md5_len8`, `alnum_md5_len7`,
`alnum_md5_len8`, `all_md5_len6`, `all_md5_len7`, and `all_md5_len8`.

Average thread-level results:

| Benchmark type | Threads | Avg median time (s) | Avg speedup | Avg efficiency | Avg hashes/s |
|---|---:|---:|---:|---:|---:|
| Generated brute force | 1 | 0.268 | 0.677x | 0.677 | 1,855,976 |
| Generated brute force | 2 | 0.152 | 0.867x | 0.433 | 3,891,962 |
| Generated brute force | 4 | 0.096 | 1.149x | 0.287 | 7,850,413 |
| Generated brute force | 8 | 0.083 | 1.227x | 0.153 | 12,378,878 |
| Wordlist dictionary | 1 | 0.019 | 1.008x | 1.008 | 2,808,233 |
| Wordlist dictionary | 2 | 0.008 | 2.903x | 1.452 | 5,391,461 |
| Wordlist dictionary | 4 | 0.005 | 3.989x | 0.997 | 9,811,366 |
| Wordlist dictionary | 8 | 0.003 | 7.873x | 0.984 | 14,511,496 |

Generated brute-force results at 8 threads by charset:

| Charset | Completed cases | Avg median time (s) | Avg speedup | Avg efficiency |
|---|---:|---:|---:|---:|
| digit | 5 | 0.030 | 1.873x | 0.234 |
| special | 5 | 0.052 | 1.668x | 0.209 |
| alpha | 4 | 0.152 | 0.795x | 0.099 |
| alnum | 3 | 0.090 | 0.532x | 0.066 |
| all | 2 | 0.144 | 0.420x | 0.052 |

## Automated Benchmark Script

The repository includes a Python benchmark runner that automates the interactive
program, captures the raw console output, and exports structured files for later
visualization.

By default, the script runs both benchmark categories for password lengths 4
through 8:

- **Generated brute-force cases**: synthetic passwords over `digit`, `alpha`,
  `alnum`, `special`, and `all` character sets.
- **Wordlist dictionary cases**: random dictionary-hit samples from
  `data/wordlist.txt`.

```bash
python scripts/benchmark.py
```

The generated brute-force matrix covers `digit`, `alpha`, `alnum`, `special`,
and `all` character sets. It uses MD5, 8 threads for the initial parallel run,
exact password lengths, and the 1/2/4/8-thread sweep. Generated brute-force
cases have a separate 180-second timeout; if a generated case exceeds that
limit, it is recorded as skipped and the script continues to the next case. By
default, each generated plaintext is selected near candidate index `100000` and
is checked against `data/wordlist.txt` so that the dictionary stage does not
accidentally solve the case before the brute-force benchmark begins.

The wordlist mode randomly samples existing words of each requested length, so
those cases benchmark the dictionary attack directly. Sampling is reproducible
through a fixed random seed.

Recommended full benchmark command:

```bash
python scripts/benchmark.py --case-source both --lengths 4-8 --wordlist-samples 10
```

Useful variants:

```bash
python scripts/benchmark.py --hash-types md5,sha1
python scripts/benchmark.py --lengths 4-6 --charsets digit,alpha,alnum
python scripts/benchmark.py --case-source wordlist --wordlist-samples 10
python scripts/benchmark.py --case-source generated
python scripts/benchmark.py --generated-timeout 300
python scripts/benchmark.py --target-index 500000
python scripts/benchmark.py --plaintext-position middle
python scripts/benchmark.py --no-sweep
```

For fully custom benchmark definitions, provide a case file:

```bash
python scripts/benchmark.py --cases benchmarks.example.json
```

The output is written to `benchmarks/`:

- `stage_results_<timestamp>.csv` and `.json`: serial and parallel results for
  each attack stage.
- `sweep_results_<timestamp>.csv` and `.json`: 1, 2, 4, and 8-thread benchmark
  sweep results.
- `raw_<timestamp>/`: the complete original console output for each case.

## Benchmark Analysis (EDA)

For notebook-based exploratory data analysis, open:

```text
notebooks/benchmark_eda.ipynb
```

The notebook uses `pandas`, `matplotlib`, and `seaborn` for a compact EDA
workflow: benchmark summary, skipped-case check, speedup by thread count,
runtime by thread count, 8-thread runtime by password length, efficiency by
thread count, and a small aggregate table exported to `reports/`.

Install the notebook dependencies if they are not already available:

```bash
pip install pandas numpy matplotlib seaborn notebook
```
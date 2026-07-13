#!/usr/bin/env python3
"""Automated benchmark runner for OpenMP Assignment.

The script drives the interactive `parallelaudit` executable through stdin,
captures the textual report, and exports structured CSV/JSON files that can be
used later for visualization.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import re
import subprocess
import sys
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = ROOT / "benchmarks"
WORDLIST_PATH = ROOT / "data" / "wordlist.txt"

HASH_TYPES = {
    "md5": "1",
    "sha1": "2",
}

CHARSETS = {
    "alpha": "1",
    "digit": "2",
    "alnum": "3",
    "special": "4",
    "all": "5",
}

CHARSET_ALPHABETS = {
    "alpha": "abcdefghijklmnopqrstuvwxyz",
    "digit": "0123456789",
    "alnum": "abcdefghijklmnopqrstuvwxyz0123456789",
    "special": "!@#$%^&*()-_=+",
    "all": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+",
}

DEFAULT_CHARSETS = ["digit", "alpha", "alnum", "special", "all"]
DEFAULT_LENGTHS = [4, 5, 6, 7, 8]


@dataclass(frozen=True)
class BenchmarkCase:
    name: str
    plaintext: str
    hash_type: str
    threads: int
    charset: str
    min_len: int
    max_len: int
    source: str = "generated"
    sweep: bool = True


@dataclass
class StageResult:
    case: str
    source: str
    hash_type: str
    charset: str
    password_length: int
    plaintext: str
    stage: str
    version: str
    time_seconds: float
    words_tried: int
    result: str
    threads: int
    speedup: float
    efficiency: float
    rate_hashes_per_second: float


@dataclass
class SweepResult:
    case: str
    source: str
    hash_type: str
    charset: str
    password_length: int
    plaintext: str
    stage: str
    threads: int
    median_seconds: float
    speedup: float
    efficiency: float
    rate_hashes_per_second: float


def load_wordlist_passwords() -> set[str]:
    if not WORDLIST_PATH.exists():
        return set()
    return {
        line.strip()
        for line in WORDLIST_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    }


def load_wordlist_entries() -> list[str]:
    if not WORDLIST_PATH.exists():
        raise FileNotFoundError(f"Wordlist not found: {WORDLIST_PATH}")
    return [
        line.strip()
        for line in WORDLIST_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    ]


def candidate_at_index(alphabet: str, length: int, index: int) -> str:
    base = len(alphabet)
    chars = [""] * length
    for pos in range(length - 1, -1, -1):
        chars[pos] = alphabet[index % base]
        index //= base
    return "".join(chars)


def generated_plaintext(
    charset: str,
    length: int,
    position: str,
    forbidden_passwords: set[str],
    target_index: int,
) -> str:
    alphabet = CHARSET_ALPHABETS[charset]
    space = len(alphabet) ** length
    if position == "first":
        start = 0
        step = 1
    if position == "sampled":
        start = min(max(target_index, 0), space - 1)
        candidate_ranges = [range(start, space), range(start - 1, -1, -1)]
        for candidate_range in candidate_ranges:
            for index in candidate_range:
                candidate = candidate_at_index(alphabet, length, index)
                if candidate not in forbidden_passwords:
                    return candidate
        raise ValueError(
            f"could not generate a {charset} password of length {length} outside the wordlist"
        )
    if position == "middle":
        start = space // 2
        step = 1
    if position == "last":
        start = space - 1
        step = -1
    if position not in {"first", "sampled", "middle", "last"}:
        raise ValueError(f"unsupported plaintext position {position!r}")

    index = start
    while 0 <= index < space:
        candidate = candidate_at_index(alphabet, length, index)
        if candidate not in forbidden_passwords:
            return candidate
        index += step

    raise ValueError(
        f"could not generate a {charset} password of length {length} outside the wordlist"
    )


def generate_matrix_cases(
    lengths: list[int],
    charsets: list[str],
    hash_types: list[str],
    threads: int,
    sweep: bool,
    plaintext_position: str,
    target_index: int,
) -> list[BenchmarkCase]:
    cases: list[BenchmarkCase] = []
    forbidden_passwords = load_wordlist_passwords()
    for hash_type in hash_types:
        for charset in charsets:
            for length in lengths:
                plaintext = generated_plaintext(
                    charset,
                    length,
                    plaintext_position,
                    forbidden_passwords,
                    target_index,
                )
                cases.append(
                    BenchmarkCase(
                        name=f"{charset}_{hash_type}_len{length}",
                        plaintext=plaintext,
                        hash_type=hash_type,
                        threads=threads,
                        charset=charset,
                        min_len=length,
                        max_len=length,
                        source="generated",
                        sweep=sweep,
                    )
                )
    return cases


def generate_wordlist_sample_cases(
    lengths: list[int],
    hash_types: list[str],
    threads: int,
    sweep: bool,
    samples_per_length: int,
    seed: int,
) -> list[BenchmarkCase]:
    entries = load_wordlist_entries()
    rng = random.Random(seed)
    cases: list[BenchmarkCase] = []

    for hash_type in hash_types:
        for length in lengths:
            candidates = sorted({word for word in entries if len(word) == length})
            if not candidates:
                print(f"Skipping wordlist length {length}: no entries found.", file=sys.stderr)
                continue

            sample_count = min(samples_per_length, len(candidates))
            sampled_words = rng.sample(candidates, sample_count)
            for sample_index, plaintext in enumerate(sampled_words, start=1):
                cases.append(
                    BenchmarkCase(
                        name=f"wordlist_{hash_type}_len{length}_sample{sample_index}",
                        plaintext=plaintext,
                        hash_type=hash_type,
                        threads=threads,
                        charset="wordlist",
                        min_len=length,
                        max_len=length,
                        source="wordlist",
                        sweep=sweep,
                    )
                )
    return cases


def load_cases(path: Path) -> list[BenchmarkCase]:
    with path.open("r", encoding="utf-8") as fh:
        raw_cases = json.load(fh)

    cases: list[BenchmarkCase] = []
    for item in raw_cases:
        cases.append(
            BenchmarkCase(
                name=str(item["name"]),
                plaintext=str(item["plaintext"]),
                hash_type=str(item.get("hash_type", "md5")).lower(),
                threads=int(item.get("threads", 8)),
                charset=str(item.get("charset", "digit")).lower(),
                min_len=int(item.get("min_len", 1)),
                max_len=int(item.get("max_len", 4)),
                source=str(item.get("source", "generated")).lower(),
                sweep=bool(item.get("sweep", True)),
            )
        )
    return cases


def executable_path(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)

    candidates = [
        ROOT / "parallelaudit.exe",
        ROOT / "parallelaudit",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate

    raise FileNotFoundError(
        "Could not find parallelaudit executable. Run `make` first or pass --exe."
    )


def validate_case(case: BenchmarkCase) -> None:
    if case.hash_type not in HASH_TYPES:
        raise ValueError(f"{case.name}: unsupported hash_type {case.hash_type!r}")
    if case.source not in {"generated", "wordlist"}:
        raise ValueError(f"{case.name}: unsupported source {case.source!r}")
    if case.source == "generated" and case.charset not in CHARSETS:
        raise ValueError(f"{case.name}: unsupported charset {case.charset!r}")
    if case.min_len < 1 or case.max_len < case.min_len:
        raise ValueError(f"{case.name}: invalid length range")
    if case.threads < 1:
        raise ValueError(f"{case.name}: thread count must be positive")
    if len(case.plaintext) < case.min_len or len(case.plaintext) > case.max_len:
        raise ValueError(
            f"{case.name}: plaintext length must be inside the configured length range"
        )


def input_script(case: BenchmarkCase) -> str:
    sweep_answer = "y" if case.sweep else "n"
    lines = [
        "2",
        HASH_TYPES[case.hash_type],
        case.plaintext,
        str(case.threads),
    ]
    if case.source == "generated":
        lines.extend(
            [
                CHARSETS[case.charset],
                str(case.min_len),
                str(case.max_len),
                sweep_answer,
            ]
        )
    else:
        lines.append(sweep_answer)
    return "\n".join(lines) + "\n"


def run_case(exe: Path, case: BenchmarkCase, timeout_seconds: int) -> str:
    completed = subprocess.run(
        [str(exe)],
        input=input_script(case),
        text=True,
        capture_output=True,
        cwd=ROOT,
        timeout=timeout_seconds,
        check=False,
    )
    output = completed.stdout
    if completed.stderr:
        output += "\n[stderr]\n" + completed.stderr
    if completed.returncode != 0:
        raise RuntimeError(
            f"{case.name}: executable exited with code {completed.returncode}\n{output}"
        )
    return output


def timeout_for_case(case: BenchmarkCase, default_timeout: int, generated_timeout: int) -> int:
    if case.source == "generated":
        return generated_timeout
    return default_timeout


def parse_stage_results(case: BenchmarkCase, output: str) -> list[StageResult]:
    results: list[StageResult] = []
    stage_blocks = re.finditer(
        r"----- (?P<stage>Stage [12]: .+?) -----\n(?P<body>.*?)(?=\n(?:-----|===========|Dictionary attack did not find|Run 1/2/4/8|$))",
        output,
        flags=re.S,
    )

    for match in stage_blocks:
        stage = match.group("stage").strip()
        body = match.group("body")
        rows = {}
        for version in ("Serial", "Parallel"):
            row_match = re.search(
                rf"^{version}\s+(?P<time>[0-9.]+)\s+(?P<words>[0-9]+)\s+(?P<result>.+?)\s*$",
                body,
                flags=re.M,
            )
            if row_match:
                rows[version] = row_match

        speedup = parse_float_line(body, "Speedup")
        efficiency = parse_float_line(body, "Efficiency")
        serial_rate = parse_rate_line(body, "Serial rate")
        parallel_rate = parse_rate_line(body, "Parallel rate")

        for version, row in rows.items():
            results.append(
                StageResult(
                    case=case.name,
                    source=case.source,
                    hash_type=case.hash_type,
                    charset=case.charset,
                    password_length=len(case.plaintext),
                    plaintext=case.plaintext,
                    stage=stage,
                    version=version.lower(),
                    time_seconds=float(row.group("time")),
                    words_tried=int(row.group("words")),
                    result=row.group("result").strip(),
                    threads=case.threads if version == "Parallel" else 1,
                    speedup=speedup if version == "Parallel" else 1.0,
                    efficiency=efficiency if version == "Parallel" else 1.0,
                    rate_hashes_per_second=parallel_rate
                    if version == "Parallel"
                    else serial_rate,
                )
            )

    return results


def parse_sweep_results(case: BenchmarkCase, output: str) -> list[SweepResult]:
    results: list[SweepResult] = []
    sweep_match = re.search(
        r"===== Benchmark sweep: (?P<stage>.+?) =====\n(?P<body>.*?)(?=\nSpeedup graph|\nDone\.|$)",
        output,
        flags=re.S,
    )
    if not sweep_match:
        return results

    stage = sweep_match.group("stage").strip()
    body = sweep_match.group("body")
    for row in re.finditer(
        r"^(?P<threads>\d+)\s+(?P<median>[0-9.]+)\s+(?P<speedup>[0-9.]+)\s+(?P<efficiency>[0-9.]+)\s+(?P<rate>[0-9.]+)\s*$",
        body,
        flags=re.M,
    ):
        results.append(
            SweepResult(
                case=case.name,
                source=case.source,
                hash_type=case.hash_type,
                charset=case.charset,
                password_length=len(case.plaintext),
                plaintext=case.plaintext,
                stage=stage,
                threads=int(row.group("threads")),
                median_seconds=float(row.group("median")),
                speedup=float(row.group("speedup")),
                efficiency=float(row.group("efficiency")),
                rate_hashes_per_second=float(row.group("rate")),
            )
        )
    return results


def parse_float_line(text: str, label: str) -> float:
    match = re.search(rf"^{re.escape(label)}\s*:\s*([0-9.]+)", text, flags=re.M)
    return float(match.group(1)) if match else 0.0


def parse_rate_line(text: str, label: str) -> float:
    match = re.search(rf"^{re.escape(label)}\s*:\s*([0-9.]+)\s+hashes/s", text, flags=re.M)
    return float(match.group(1)) if match else 0.0


def write_csv(path: Path, rows: Iterable[object]) -> None:
    rows = list(rows)
    if not rows:
        path.write_text("", encoding="utf-8")
        return

    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(asdict(rows[0]).keys()))
        writer.writeheader()
        for row in rows:
            writer.writerow(asdict(row))


def write_json(path: Path, rows: Iterable[object]) -> None:
    payload = [asdict(row) for row in rows]
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def parse_lengths(value: str) -> list[int]:
    value = value.strip()
    if not value:
        raise ValueError("length list cannot be empty")
    if "-" in value:
        start_text, end_text = value.split("-", 1)
        start = int(start_text)
        end = int(end_text)
        if start < 1 or end < start:
            raise ValueError(f"invalid length range {value!r}")
        return list(range(start, end + 1))

    lengths = [int(part.strip()) for part in value.split(",") if part.strip()]
    if not lengths or any(length < 1 for length in lengths):
        raise ValueError(f"invalid length list {value!r}")
    return lengths


def parse_csv_choices(value: str, allowed: dict[str, str], label: str) -> list[str]:
    choices = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not choices:
        raise ValueError(f"{label} list cannot be empty")

    invalid = [choice for choice in choices if choice not in allowed]
    if invalid:
        allowed_values = ", ".join(allowed)
        raise ValueError(
            f"unsupported {label} value(s): {', '.join(invalid)}. "
            f"Allowed values: {allowed_values}"
        )
    return choices


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Run ParallelAudit/OpenMP Assignment benchmarks and export CSV/JSON data."
    )
    parser.add_argument("--exe", help="Path to parallelaudit executable.")
    parser.add_argument(
        "--cases",
        type=Path,
        help="JSON file containing explicit benchmark cases. If omitted, a full matrix is generated.",
    )
    parser.add_argument(
        "--lengths",
        default="4-8",
        help="Length set for generated matrix, e.g. 4-8 or 4,5,6. Default: 4-8",
    )
    parser.add_argument(
        "--charsets",
        default=",".join(DEFAULT_CHARSETS),
        help="Comma-separated charset list for generated matrix. Default: digit,alpha,alnum,special,all",
    )
    parser.add_argument(
        "--hash-types",
        default="md5",
        help="Comma-separated hash type list for generated matrix. Default: md5",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=8,
        help="Thread count used by each generated matrix case. Default: 8",
    )
    parser.add_argument(
        "--case-source",
        choices=["generated", "wordlist", "both"],
        default="both",
        help=(
            "Benchmark case source when --cases is omitted. "
            "generated = brute-force matrix, wordlist = random dictionary samples, both = both sets. "
            "Default: both"
        ),
    )
    parser.add_argument(
        "--wordlist-samples",
        type=int,
        default=3,
        help="Random wordlist samples per requested length. Default: 3",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=4211,
        help="Random seed for reproducible wordlist sampling. Default: 4211",
    )
    parser.add_argument(
        "--no-sweep",
        action="store_true",
        help="Disable the 1/2/4/8-thread sweep for all cases.",
    )
    parser.add_argument(
        "--no-generated-sweep",
        action="store_true",
        help=(
            "Disable 1/2/4/8-thread sweeps for generated brute-force cases. "
            "Generated sweeps are enabled by default."
        ),
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop immediately if a case times out or fails. By default, failed cases are recorded and skipped.",
    )
    parser.add_argument(
        "--plaintext-position",
        choices=["first", "sampled", "middle", "last"],
        default="sampled",
        help=(
            "Where generated passwords fall within each charset enumeration. "
            "Default: sampled, which keeps large all/alnum length-8 cases tractable."
        ),
    )
    parser.add_argument(
        "--target-index",
        type=int,
        default=100000,
        help=(
            "Approximate brute-force candidate index for --plaintext-position sampled. "
            "Default: 100000"
        ),
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=f"Directory for benchmark output files. Default: {DEFAULT_OUT_DIR}",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Per-case timeout in seconds for non-generated cases. Default: 600",
    )
    parser.add_argument(
        "--generated-timeout",
        type=int,
        default=180,
        help=(
            "Per-case timeout in seconds for generated brute-force cases. "
            "Default: 180"
        ),
    )
    args = parser.parse_args(argv)

    exe = executable_path(args.exe)
    if args.cases:
        cases = load_cases(args.cases)
    else:
        lengths = parse_lengths(args.lengths)
        hash_types = parse_csv_choices(args.hash_types, HASH_TYPES, "hash type")
        cases = []
        if args.case_source in {"generated", "both"}:
            cases.extend(
                generate_matrix_cases(
                    lengths=lengths,
                    charsets=parse_csv_choices(args.charsets, CHARSETS, "charset"),
                    hash_types=hash_types,
                    threads=args.threads,
                    sweep=not args.no_sweep and not args.no_generated_sweep,
                    plaintext_position=args.plaintext_position,
                    target_index=args.target_index,
                )
            )
        if args.case_source in {"wordlist", "both"}:
            if args.wordlist_samples < 1:
                raise ValueError("--wordlist-samples must be at least 1")
            cases.extend(
                generate_wordlist_sample_cases(
                    lengths=lengths,
                    hash_types=hash_types,
                    threads=args.threads,
                    sweep=not args.no_sweep,
                    samples_per_length=args.wordlist_samples,
                    seed=args.seed,
                )
            )
    args.out_dir.mkdir(parents=True, exist_ok=True)

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    raw_dir = args.out_dir / f"raw_{run_id}"
    raw_dir.mkdir(parents=True, exist_ok=True)

    stage_csv = args.out_dir / f"stage_results_{run_id}.csv"
    sweep_csv = args.out_dir / f"sweep_results_{run_id}.csv"
    stage_json = args.out_dir / f"stage_results_{run_id}.json"
    sweep_json = args.out_dir / f"sweep_results_{run_id}.json"

    all_stage_results: list[StageResult] = []
    all_sweep_results: list[SweepResult] = []

    for case in cases:
        validate_case(case)
        print(f"Running {case.name}...", flush=True)
        case_timeout = timeout_for_case(case, args.timeout, args.generated_timeout)
        try:
            output = run_case(exe, case, case_timeout)
        except subprocess.TimeoutExpired as exc:
            output = ""
            if exc.stdout:
                output += exc.stdout if isinstance(exc.stdout, str) else exc.stdout.decode(errors="replace")
            if exc.stderr:
                output += "\n[stderr]\n"
                output += exc.stderr if isinstance(exc.stderr, str) else exc.stderr.decode(errors="replace")
            output += f"\n[TIMEOUT] Case {case.name} exceeded {case_timeout} seconds.\n"
            (raw_dir / f"{case.name}.timeout.txt").write_text(output, encoding="utf-8")
            print(f"Timed out: {case.name} after {case_timeout} seconds", file=sys.stderr)
            if args.fail_fast:
                return 1
            continue
        except RuntimeError as exc:
            (raw_dir / f"{case.name}.error.txt").write_text(str(exc), encoding="utf-8")
            print(f"Failed: {case.name}: {exc}", file=sys.stderr)
            if args.fail_fast:
                return 1
            continue
        (raw_dir / f"{case.name}.txt").write_text(output, encoding="utf-8")
        all_stage_results.extend(parse_stage_results(case, output))
        all_sweep_results.extend(parse_sweep_results(case, output))
        write_csv(stage_csv, all_stage_results)
        write_csv(sweep_csv, all_sweep_results)
        write_json(stage_json, all_stage_results)
        write_json(sweep_json, all_sweep_results)

    write_csv(stage_csv, all_stage_results)
    write_csv(sweep_csv, all_sweep_results)
    write_json(stage_json, all_stage_results)
    write_json(sweep_json, all_sweep_results)

    print(f"Wrote {stage_csv}")
    print(f"Wrote {sweep_csv}")
    print(f"Wrote {stage_json}")
    print(f"Wrote {sweep_json}")
    print(f"Raw outputs: {raw_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

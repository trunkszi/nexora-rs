"""Compare matching benchmark ledgers. Ratios above one favor C++."""

import argparse
import json
import math
import sys
from pathlib import Path

import ledger

SUITE = "bench_soak_tma"
SPEC = ledger.check_specs()[SUITE]["parameters"]["cross_language"]


def read(path, repo):
    values = {}
    rings = {}
    modes = set()
    for line in path.read_text().splitlines():
        row = json.loads(line)
        if (
            not isinstance(row, dict)
            or type(row.get("schema_version")) is not int
            or row["schema_version"] != 1
            or row.get("repo") != repo
            or row.get("suite") != SUITE
        ):
            raise ValueError(f"{path}: incompatible ledger")
        name = row["case_id"].removeprefix(SUITE + ".")
        if row["case_id"] != SUITE + "." + name or row["mode"] not in ledger.MODES:
            raise ValueError(f"{path}: invalid case or mode")
        modes.add(row["mode"])
        if row["status"] not in {"PASS", "NEG_CAUGHT"}:
            raise ValueError(f"{path}: failed case {name}")
        if name not in SPEC["cases"]:
            continue
        if row["status"] != "PASS" or name in values:
            raise ValueError(f"{path}: failed or duplicate {name}")
        if name == "ring_modes":
            modes_by_name = row["metrics"]["by_mode"]
            for key in ("event_driven", "sqpoll"):
                source = (
                    "defer_taskrun"
                    if key == "event_driven" and repo == "nexora"
                    else key
                )
                rings[key] = modes_by_name[source]
                for metric in SPEC["metrics"]:
                    value = rings[key][metric]
                    if (
                        type(value) not in (int, float)
                        or not math.isfinite(value)
                        or value <= 0
                    ):
                        raise ValueError(f"invalid {source}.{metric}")
        values[name] = {}
        for key in SPEC["metrics"]:
            number = row["metrics"][key]
            if (
                type(number) not in (float, int)
                or not math.isfinite(number)
                or number <= 0
            ):
                raise ValueError(f"{path}: invalid {name}.{key}")
            values[name][key] = number
    if len(modes) != 1 or values.keys() != set(SPEC["cases"]):
        raise ValueError(f"{path}: missing cases or mixed modes")
    return modes.pop(), values, rings


def compare(cpp_path, rust_path):
    mode, cpp, c_rings = read(cpp_path, SPEC["repo"])
    other, rust, r_rings = read(rust_path, "nexora-rs")

    def ratios(left, right):
        results = {}
        for name, metrics in left.items():
            results[name] = {}
            for key in SPEC["metrics"]:
                a, b = metrics[key], right[name][key]
                results[name][key] = {
                    "cpp": a,
                    "rust": b,
                    "speedup": a / b if key == "throughput_rps" else b / a,
                }
        return results

    label = (
        mode
        if mode == other
        else f"C++ {mode}, Rust {other} - smoke only, different loads"
    )
    return {
        "mode": label,
        "comparable": mode == other,
        "cases": ratios(cpp, rust),
        "by_mode": ratios(c_rings, r_rings),
    }


def markdown(report):
    lines = [
        "# C++ speedup over Rust (" + report["mode"] + ")",
        "",
        "|Case|Metric|C++|Rust|Speedup|",
        "|---|---|---:|---:|---:|",
    ]
    rows = dict(report["cases"])
    rows["defer_taskrun / event_driven"] = report["by_mode"]["event_driven"]
    rows["sqpoll / sqpoll"] = report["by_mode"]["sqpoll"]
    for name, metrics in rows.items():
        for key, m in metrics.items():
            lines.append(f"|{name}|{key}|{m['cpp']}|{m['rust']}|{m['speedup']:.6g}x|")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("cpp-ledger", "rust-ledger", "out-json", "out-md"):
        parser.add_argument("--" + flag, required=flag.endswith("ledger"), type=Path)
    args = parser.parse_args()
    try:
        report = compare(args.cpp_ledger, args.rust_ledger)
        text = json.dumps(report, indent=2, allow_nan=False) + "\n"
        if args.out_json:
            ledger.write_text(args.out_json, text)
        if args.out_md:
            ledger.write_text(args.out_md, markdown(report))
        if not args.out_json and not args.out_md:
            print(text, end="")
            print(markdown(report), file=sys.stderr)
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        OSError,
    ) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

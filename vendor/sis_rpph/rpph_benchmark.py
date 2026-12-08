import argparse
import csv
import random
import time
import tracemalloc
from dataclasses import dataclass
from math import isqrt
from pathlib import Path
from statistics import median

import numpy as np
from matplotlib import rc_context
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure


Q = 65537
SIS = "SIS"
MODULE = "Module-SIS"
ARMS = (SIS, MODULE)
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "rpph_results"

HASH_PHASES = (
    ("matrix_setup", "Matrix\nconstruction"),
    ("hash_grs", "GRS\nsyndrome"),
    ("hash_kernel", "Second-branch\nkernel"),
    ("hash_reduce", "Modular\nreduction"),
)
EVAL_PHASES = (
    ("eval_decode", "GRS difference\ndecoding"),
    ("eval_check", "Second-branch\nverification"),
)
PLOT_STYLE = {
    "font.size": 16,
    "figure.titlesize": 25,
    "figure.titleweight": "bold",
    "axes.labelsize": 18,
    "axes.labelpad": 8,
    "xtick.labelsize": 16,
    "ytick.labelsize": 16,
    "legend.fontsize": 16,
    "savefig.bbox": None,
}


def packed_bytes(bits):
    return (bits + 7) // 8


def ensure(condition, message):
    if not condition:
        raise RuntimeError(message)


def add_shift(result, polynomials, shift):
    """Add X**shift times each polynomial modulo X**N + 1."""
    if shift == 0:
        result += polynomials
        return

    split = result.shape[1] - shift
    result[:, shift:] += polynomials[:, :split]
    result[:, :shift] -= polynomials[:, split:]


@dataclass
class Backend:
    name: str
    matrix: np.ndarray
    q: int

    def pack(self, x):
        if self.name == SIS:
            return x

        m, _, degree = self.matrix.shape
        padding = m * degree - x.size
        if padding:
            x = np.pad(x, (0, padding))
        return x.reshape(m, degree)

    def kernel(self, x):
        if self.name == SIS:
            return np.einsum("j,ji->i", x, self.matrix, dtype=np.int64)

        _, k, degree = self.matrix.shape
        result = np.zeros((k, degree), dtype=np.int64)
        for shift in range(degree):
            weighted = np.einsum(
                "m,mki->ki", x[:, shift], self.matrix, dtype=np.int64
            )
            add_shift(result, weighted, shift)
        return result

    def kernel_batched(self, x):
        if self.name == SIS:
            return self.kernel(x)

        _, k, degree = self.matrix.shape
        weighted = np.einsum("ms,mji->sji", x, self.matrix, dtype=np.int64)
        result = np.zeros((k, degree), dtype=np.int64)
        for shift in range(degree):
            add_shift(result, weighted[shift], shift)
        return result

    def reduce(self, raw):
        return raw.ravel() % self.q

    def tag(self, x):
        return self.reduce(self.kernel(self.pack(x)))

    def tag_batched(self, x):
        return self.reduce(self.kernel_batched(self.pack(x)))

    def sparse_tag(self, positions, signs):
        if self.name == SIS:
            raw = np.einsum(
                "j,ji->i", signs, self.matrix[positions], dtype=np.int64
            )
            return self.reduce(raw)

        _, k, degree = self.matrix.shape
        result = np.zeros((k, degree), dtype=np.int64)
        for position, sign in zip(positions, signs):
            block, shift = divmod(int(position), degree)
            add_shift(
                result, self.matrix[block].astype(np.int64) * int(sign), shift
            )
        return self.reduce(result)


def expand_module(backend, length):
    _, k, degree = backend.matrix.shape
    expanded = np.empty((length, k * degree), dtype=backend.matrix.dtype)
    coeffs = backend.matrix.astype(np.int64)

    for shift in range(degree):
        rolled = np.roll(coeffs, shift, axis=2)
        rolled[:, :, :shift] *= -1
        rows = expanded[shift::degree]
        rows[:] = (rolled[:len(rows)] % backend.q).reshape(len(rows), k * degree)

    return Backend(SIS, expanded, backend.q)


def berlekamp_massey(sequence):
    sequence = [int(value) for value in sequence]
    size = len(sequence)
    locator = [1] + [0] * size
    previous = locator.copy()
    degree, shift, last = 0, 1, 1

    for i, value in enumerate(sequence):
        discrepancy = (
            value + sum(locator[j] * sequence[i - j] for j in range(1, degree + 1))
        ) % Q

        if discrepancy == 0:
            shift += 1
            continue

        saved = locator.copy()
        factor = discrepancy * pow(last, -1, Q) % Q

        for j in range(size + 1 - shift):
            locator[j + shift] = (locator[j + shift] - factor * previous[j]) % Q

        if 2 * degree <= i:
            degree, shift, last = i + 1 - degree, 1, discrepancy
            previous = saved
        else:
            shift += 1

    return locator[:degree + 1], degree


def solve_modular(matrix, rhs):
    rows = [
        [int(value) for value in row] + [int(target)]
        for row, target in zip(matrix, rhs)
    ]
    size = len(rows)

    for col in range(size):
        pivot = next((i for i in range(col, size) if rows[i][col]), None)
        if pivot is None:
            return None

        rows[col], rows[pivot] = rows[pivot], rows[col]
        inverse = pow(rows[col][col], -1, Q)
        rows[col] = [value * inverse % Q for value in rows[col]]

        for i in range(size):
            if i != col and rows[i][col]:
                factor = rows[i][col]
                rows[i] = [
                    (value - factor * pivot_value) % Q
                    for value, pivot_value in zip(rows[i], rows[col])
                ]

    return np.array([row[-1] for row in rows], dtype=np.int64)


class GRS:
    def __init__(self, length, t):
        self.t = t
        self.points = np.arange(1, length + 1, dtype=np.int64)
        self.columns = np.empty((length, 2 * t), dtype=np.uint32)
        self.columns[:, 0] = 1

        for power in range(1, 2 * t):
            self.columns[:, power] = (
                self.columns[:, power - 1] * self.points
            ) % Q

    def syndrome(self, x):
        return np.einsum("j,jr->r", x, self.columns, dtype=np.int64) % Q

    def decode(self, sequence):
        locator, degree = berlekamp_massey(sequence)

        if degree > self.t:
            return None

        if degree == 0:
            if np.any(sequence):
                return None
            return np.empty(0, dtype=np.intp), np.empty(0, dtype=np.int64)

        # Evaluate the reciprocal locator at the original field points.
        values = np.full(self.points.size, locator[0], dtype=np.int64)
        for coefficient in locator[1:]:
            values = (values * self.points + coefficient) % Q

        positions = np.flatnonzero(values == 0)
        if positions.size != degree:
            return None

        columns = self.columns[positions]
        magnitudes = solve_modular(columns[:, :degree].T, sequence[:degree])

        if magnitudes is None or not np.all(
            (magnitudes == 1) | (magnitudes == Q - 1)
        ):
            return None

        signs = np.where(magnitudes == 1, 1, -1)
        rebuilt = np.einsum("j,jr->r", signs, columns, dtype=np.int64) % Q

        if np.array_equal(rebuilt, sequence):
            return positions, signs
        return None


def hash_rpph(grs, backend, x):
    return grs.syndrome(x), backend.tag(x)


def check_candidate(backend, candidate, expected):
    positions, signs = candidate
    return np.array_equal(backend.sparse_tag(positions, signs), expected)


def eval_rpph(grs, backend, left, right):
    candidate = grs.decode((left[0] - right[0]) % Q)
    if candidate is None:
        return False

    return check_candidate(
        backend, candidate, (left[1] - right[1]) % backend.q
    )


def make_pairs(rng, length, samples, density, distance):
    x = (rng.random((samples, length)) < density).astype(np.int8)
    y = x.copy()

    for i in range(samples):
        positions = rng.choice(length, size=distance, replace=False)
        y[i, positions] ^= 1

    return x, y


def validate(grs, sis, module, x, y, distance):
    expanded = expand_module(module, x.shape[1])

    def check_pair(left, right, weight):
        for backend in (sis, module):
            a = hash_rpph(grs, backend, left)
            b = hash_rpph(grs, backend, right)
            ensure(
                eval_rpph(grs, backend, a, b) == (weight <= grs.t),
                f"{backend.name}: unexpected Eval decision at distance {weight}",
            )

    for left, right in zip(x, y):
        for row in (left, right):
            tag = module.tag(row)
            ensure(
                np.array_equal(tag, expanded.tag(row)),
                "Module matrix expansion mismatch",
            )
            ensure(
                np.array_equal(tag, module.tag_batched(row)),
                "Batched kernel mismatch",
            )
        check_pair(left, right, distance)

    left = x[0]
    for weight in sorted({0, 1, grs.t - 1, grs.t, grs.t + 1}):
        right = left.copy()
        right[:weight] ^= 1
        check_pair(left, right, weight)

        if weight <= grs.t:
            candidate = grs.decode((grs.syndrome(left) - grs.syndrome(right)) % Q)
            ensure(candidate is not None, "Missing in-radius difference")

            positions, signs = candidate
            diff = np.zeros_like(left)
            diff[positions] = signs
            ensure(np.array_equal(diff, left - right), "Incorrect recovered difference")

        if weight == grs.t:
            for backend in (sis, module):
                a = hash_rpph(grs, backend, left)
                b = hash_rpph(grs, backend, right)
                changed = a[1].copy()
                changed[0] = (changed[0] + 1) % backend.q
                ensure(
                    not eval_rpph(grs, backend, (a[0], changed), b),
                    f"{backend.name}: a changed tag was accepted",
                )


def prepare_stages(grs, backend, x, y, sx, sy, candidates, seed, degree):
    matrix_shape = backend.matrix.shape
    dtype = backend.matrix.dtype
    arm = int(backend.name == MODULE)
    base_seed = [seed, x.shape[1], degree, arm]

    matrix_rng = np.random.default_rng([*base_seed, 31])
    full_rng = np.random.default_rng([*base_seed, 32])

    def draw_matrix(rng):
        return rng.integers(0, backend.q, size=matrix_shape, dtype=dtype)

    def setup_and_hash(i):
        fresh = Backend(backend.name, draw_matrix(full_rng), backend.q)
        return hash_rpph(grs, fresh, x[i])

    # Already-prepared inputs for isolated kernel and reduction measurements.
    packed = [backend.pack(row) for row in x]
    raw = [backend.kernel(row) for row in packed]
    left = [(s, backend.reduce(v)) for s, v in zip(sx, raw)]
    right = [(s, backend.tag(row)) for s, row in zip(sy, y)]

    candidates_to_check = [
        (candidate, (a[1] - b[1]) % backend.q)
        for candidate, a, b in zip(candidates, left, right)
        if candidate is not None
    ]
    count = len(x)

    stages = {
        "matrix_setup": (lambda i: draw_matrix(matrix_rng), count),
        "setup_hash_total": (setup_and_hash, count),
        "hash_total": (lambda i: hash_rpph(grs, backend, x[i]), count),
        "hash_grs": (lambda i: grs.syndrome(x[i]), count),
        "hash_kernel": (lambda i: backend.kernel(packed[i]), count),
        "hash_reduce": (lambda i: backend.reduce(raw[i]), count),
        "hash_lattice": (lambda i: backend.tag(x[i]), count),
        "hash_kernel_batched": (
            lambda i: backend.kernel_batched(packed[i]), count
        ),
        "hash_total_batched": (
            lambda i: (grs.syndrome(x[i]), backend.tag_batched(x[i])), count
        ),
        "eval_total": (
            lambda i: eval_rpph(grs, backend, left[i], right[i]), count
        ),
        "eval_decode": (lambda i: grs.decode((sx[i] - sy[i]) % Q), count),
    }

    if candidates_to_check:
        stages["eval_check"] = (
            lambda i: check_candidate(backend, *candidates_to_check[i]),
            len(candidates_to_check),
        )

    return stages


def batch_time(stage, loops):
    operation, count = stage
    for i in range(min(3, count)):
        operation(i)

    start = time.perf_counter_ns()
    for _ in range(loops):
        for i in range(count):
            operation(i)

    return (time.perf_counter_ns() - start) / (1000 * count * loops)


def tracked_peak(stage):
    operation, count = stage
    peak_bytes = 0

    for i in range(min(3, count)):
        tracemalloc.start()
        try:
            baseline = tracemalloc.get_traced_memory()[0]
            tracemalloc.reset_peak()
            result = operation(i)
            peak = tracemalloc.get_traced_memory()[1]
            peak_bytes = max(peak_bytes, peak - baseline)
            del result
        finally:
            tracemalloc.stop()

    return peak_bytes


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def summarize(rows):
    groups = {}
    for row in rows:
        groups.setdefault((row["D"], row["N"], row["stage"]), []).append(row)

    results = []
    for group in groups.values():
        row = group[0]
        record = {
            key: row[key]
            for key in ("D", "N", "k", "m", "n", "t", "Q", "q",
                        "distance", "density", "stage")
        }
        record["paired_batches"] = len(group)
        for field in ("sis_us", "module_us", "delta_us", "module_over_sis"):
            record[field] = median(item[field] for item in group)
        results.append(record)

    return results


def load_rows(path):
    if not path.is_file():
        raise FileNotFoundError(f"Required benchmark CSV is missing: {path}")
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def display_png(data):
    try:
        from IPython import get_ipython
        from IPython.display import Image, display
    except ImportError:
        return

    shell = get_ipython()
    if shell is not None and getattr(shell, "kernel", None) is not None:
        display(Image(data=data, format="png"))


def comparison_figure(labels, first, second, title, xlabel, ylabel, parameters,
                      names, value_format=None):
    width = max(10.5, 2.15 * len(labels))
    figure = Figure(figsize=(width, 6.2))
    FigureCanvasAgg(figure)
    ax = figure.subplots()
    figure.subplots_adjust(left=0.13, right=0.87, top=0.76, bottom=0.17)
    figure.suptitle(title, x=0.5, y=0.965, ha="center")
    figure.text(0.5, 0.875, parameters, ha="center", va="center", fontsize=13)

    positions = np.arange(len(labels))
    blue = ax.bar(positions - 0.19, first, 0.34, label=names[0], color="#366EAA")
    orange = ax.bar(positions + 0.19, second, 0.34, label=names[1], color="#DD7F37")
    ax.set_xticks(positions, labels)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.set_axisbelow(True)
    ax.grid(axis="y", alpha=0.2)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.015), ncol=2, frameon=False)
    if value_format:
        ax.margins(y=0.15)
        ax.bar_label(blue, fmt=value_format, padding=3, fontsize=11)
        ax.bar_label(orange, fmt=value_format, padding=3, fontsize=11)
    ax.set_ylim(bottom=0)
    return figure


@rc_context(PLOT_STYLE)
def plot_results(out, summary=None, space=None):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    print(f"[PLOT] Output folder: {out}", flush=True)

    if summary is None:
        summary = load_rows(out / "timing_summary.csv")
    if space is None:
        space = load_rows(out / "space.csv")
    if not summary or not space:
        raise ValueError("The benchmark CSV files must contain data rows.")

    lookup = {(int(r["D"]), int(r["N"]), r["stage"]): r for r in summary}
    cases = {}
    for row in summary:
        cases.setdefault(int(row["D"]), set()).add((int(row["N"]), int(row["k"])))
    space_by_case = {}
    for row in space:
        key = int(row["D"]), int(row["N"]), row["backend"]
        space_by_case.setdefault(key, []).append(row)
    saved = []
    names = ("SIS-RPPH", "Module-SIS-RPPH")
    batched_names = ("Module-SIS direct", "Module-SIS batched")

    def save(labels, first, second, filename, title, xlabel, ylabel, parameters,
             legend=names, value_format=None):
        figure = comparison_figure(
            labels, first, second, title, xlabel, ylabel, parameters, legend, value_format
        )
        path = out / filename
        figure.savefig(path, dpi=180)

        payload = path.read_bytes()
        if not payload.startswith(b"\x89PNG\r\n\x1a\n"):
            raise OSError(f"Invalid PNG written: {path}")

        saved.append(path)
        print(f"[PLOT] Saved {path} ({len(payload)} bytes)", flush=True)
        display_png(payload)

    totals = (
        ("hash_total", "Full Hash with an existing matrix", "Full Hash latency (µs/call)"),
        ("setup_hash_total", "Matrix construction and first Hash", "Total latency (µs/call)"),
        ("eval_total", "Full Eval", "Full Eval latency (µs/call)"),
    )
    space_fields = (
        ("matrix_bytes", "Public matrix size", "Matrix size (KiB)", 1024),
        ("digest_packed_bytes", "Packed digest size", "Digest size (bytes)", 1),
        ("hash_peak_bytes", "Tracked peak allocation during Hash", "Incremental peak (KiB)", 1024),
        ("eval_peak_bytes", "Tracked peak allocation during Eval", "Incremental peak (KiB)", 1024),
    )
    alternatives = (
        ("hash_kernel", "hash_kernel_batched", "Second-branch kernel"),
        ("hash_total", "hash_total_batched", "Full Hash"),
    )
    phase_groups = (
        (HASH_PHASES, "hash_phases", "Isolated Hash measurements", "Matrix setup and Hash stages"),
        (EVAL_PHASES, "eval_phases", "Isolated Eval measurements", "Eval stage"),
    )

    for d, configurations in sorted(cases.items()):
        configurations = sorted(configurations)
        degrees = [degree for degree, _ in configurations]
        labels = [f"({degree}, {k})" for degree, k in configurations]
        config_axis = "Module configuration (N, k)"
        suffix = f"_D{d}" if len(cases) > 1 else ""
        reference = lookup[d, degrees[0], "hash_total"]
        parameters = (
            f"D={d}, n={reference['n']}, t={reference['t']}, "
            f"q={reference['q']}, Q={reference['Q']}"
        )

        def timing(stage, field):
            return [float(lookup[d, degree, stage][field]) for degree in degrees]

        def memory(field, backend, divisor):
            return [
                median(int(row[field]) for row in space_by_case[d, degree, backend]) / divisor
                for degree in degrees
            ]

        for stage, title, ylabel in totals:
            # Older CSV files may predate the combined construction and Hash measurement.
            if all((d, degree, stage) in lookup for degree in degrees):
                save(
                    labels, timing(stage, "sis_us"), timing(stage, "module_us"),
                    f"{stage}{suffix}.png", title, config_axis, ylabel, parameters,
                )

        for field, title, ylabel, divisor in space_fields:
            save(
                labels, memory(field, SIS, divisor), memory(field, MODULE, divisor),
                f"{field}{suffix}.png", title, config_axis, ylabel, parameters,
                value_format="%.0f" if divisor == 1 else "%.2f",
            )

        for degree, k in configurations:
            for phases, filename, title, xlabel in phase_groups:
                available = [
                    (lookup[d, degree, stage], label)
                    for stage, label in phases if (d, degree, stage) in lookup
                ]
                if available:
                    save(
                        [label for _, label in available],
                        [float(row["sis_us"]) for row, _ in available],
                        [float(row["module_us"]) for row, _ in available],
                        f"{filename}_D{d}_N{degree}.png", title, xlabel, "Time (µs/call)",
                        f"{parameters}, N={degree}, k={k}",
                        value_format="%.2f",
                    )

        for direct, batched, title in alternatives:
            if all(
                (d, degree, stage) in lookup
                for degree in degrees for stage in (direct, batched)
            ):
                save(
                    labels, timing(direct, "module_us"), timing(batched, "module_us"),
                    f"{batched}{suffix}.png", f"Direct and batched {title.lower()}",
                    config_axis, "Time (µs/call)", parameters, legend=batched_names,
                )

        batched_peak = "hash_batched_peak_bytes"
        if all(
            row.get(batched_peak) not in (None, "")
            for degree in degrees for row in space_by_case[d, degree, MODULE]
        ):
            save(
                labels, memory("hash_peak_bytes", MODULE, 1024),
                memory(batched_peak, MODULE, 1024),
                f"{batched_peak}{suffix}.png", "Tracked peak during direct and batched Hash",
                config_axis, "Incremental peak (KiB)", parameters,
                legend=batched_names,
                value_format="%.2f",
            )

    print(f"[PLOT] Completed: {len(saved)} PNG files.", flush=True)
    return saved


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lengths", nargs="+", type=int, default=[4096])
    parser.add_argument("--degrees", nargs="+", type=int, default=[8, 16, 32, 64])
    parser.add_argument("--n", type=int, default=64)
    parser.add_argument("--t", type=int, default=8)
    parser.add_argument("--q", type=int, default=12289)
    parser.add_argument("--distance", type=int)
    parser.add_argument("--density", type=float, default=0.5)
    parser.add_argument("--samples", type=int, default=16)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--loops", type=int, default=2)
    parser.add_argument("--seeds", nargs="+", type=int, default=[1])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-only", action="store_true")
    mode.add_argument("--plot-only", action="store_true")
    args = parser.parse_args()

    if args.plot_only:
        plot_results(args.out)
        return

    d = args.t if args.distance is None else args.distance

    if min(args.n, args.t, args.samples, args.rounds, args.loops) <= 0:
        parser.error("n, t, samples, rounds and loops must be positive")
    if not 0 <= args.density <= 1 or min(args.seeds) < 0:
        parser.error("density must be in [0, 1] and seeds must be nonnegative")

    q = args.q
    if not (
        3 <= q < 2**32 and q % 2
        and all(q % divisor for divisor in range(3, isqrt(q) + 1, 2))
    ):
        parser.error("q must be an odd prime smaller than 2**32")
    if any(
        not (2 * args.t < length < Q and 0 <= d <= length)
        for length in args.lengths
    ):
        parser.error("require 2*t < D < Q and 0 <= distance <= D")
    if any(N <= 0 or N & (N - 1) or args.n % N for N in args.degrees):
        parser.error("each N must be a power of two that divides n")

    dtype = np.uint16 if q < 2**16 else np.uint32
    time_rows, space_rows = [], []

    for length in dict.fromkeys(args.lengths):
        grs = GRS(length, args.t)

        for seed in dict.fromkeys(args.seeds):
            rng = np.random.default_rng([seed, length, 0])
            x, y = make_pairs(rng, length, args.samples, args.density, d)
            sx = [grs.syndrome(row) for row in x]
            sy = [grs.syndrome(row) for row in y]
            candidates = [grs.decode((a - b) % Q) for a, b in zip(sx, sy)]

            sis_rng = np.random.default_rng([seed, length, 1])
            sis = Backend(
                SIS, sis_rng.integers(0, q, (length, args.n), dtype=dtype), q
            )

            for degree in dict.fromkeys(args.degrees):
                m = (length + degree - 1) // degree
                k = args.n // degree
                module_rng = np.random.default_rng([seed, length, 2, degree])
                module = Backend(
                    MODULE,
                    module_rng.integers(0, q, (m, k, degree), dtype=dtype),
                    q,
                )

                validate(grs, sis, module, x, y, d)
                print(f"CHECK OK  D={length} N={degree} k={k} seed={seed}", flush=True)
                if args.check_only:
                    continue

                config = dict(
                    D=length, N=degree, k=k, m=m, n=args.n, t=args.t,
                    Q=Q, q=q, distance=d, density=args.density, seed=seed,
                )
                stages = {
                    backend.name: prepare_stages(
                        grs, backend, x, y, sx, sy, candidates, seed, degree
                    )
                    for backend in (sis, module)
                }
                order_rng = random.Random(f"{seed}:{length}:{degree}")

                for round_index in range(args.rounds):
                    order = list(stages[SIS])
                    order_rng.shuffle(order)

                    for stage in order:
                        arms = ARMS if round_index % 2 == 0 else ARMS[::-1]
                        measured = {
                            name: batch_time(stages[name][stage], args.loops)
                            for name in arms
                        }
                        a, b = measured[SIS], measured[MODULE]

                        time_rows.append(dict(
                            config, round=round_index, stage=stage,
                            calls_per_arm=stages[SIS][stage][1] * args.loops,
                            sis_us=a, module_us=b,
                            delta_us=b - a, module_over_sis=b / a,
                        ))

                q_bits = (q - 1).bit_length()
                digest_bits = 2 * args.t * (Q - 1).bit_length() + args.n * q_bits

                for backend in (sis, module):
                    stages_for_backend = stages[backend.name]
                    space_rows.append(dict(
                        config,
                        backend=backend.name,
                        input_packed_bytes=packed_bytes(length),
                        matrix_bytes=backend.matrix.nbytes,
                        matrix_packed_bytes=packed_bytes(backend.matrix.size * q_bits),
                        grs_state_bytes=grs.columns.nbytes + grs.points.nbytes,
                        digest_packed_bytes=packed_bytes(digest_bits),
                        digest_numpy_bytes=(
                            (2 * args.t + args.n) * np.dtype("int64").itemsize
                        ),
                        hash_peak_bytes=tracked_peak(stages_for_backend["hash_total"]),
                        hash_batched_peak_bytes=tracked_peak(
                            stages_for_backend["hash_total_batched"]
                        ),
                        eval_peak_bytes=tracked_peak(stages_for_backend["eval_total"]),
                    ))

    if args.check_only:
        return

    args.out.mkdir(parents=True, exist_ok=True)
    summary = summarize(time_rows)
    write_csv(args.out / "timing_raw.csv", time_rows)
    write_csv(args.out / "timing_summary.csv", summary)
    write_csv(args.out / "space.csv", space_rows)

    for row in summary:
        if row["stage"] in ("matrix_setup", "hash_total", "setup_hash_total", "eval_total"):
            print(
                f'D={row["D"]} N={row["N"]} {row["stage"]}: '
                f'SIS {row["sis_us"]:.2f} us, Module-SIS {row["module_us"]:.2f} us, '
                f'paired ratio {row["module_over_sis"]:.2f}'
            )

    plot_results(args.out, summary, space_rows)


if __name__ == "__main__":
    main()
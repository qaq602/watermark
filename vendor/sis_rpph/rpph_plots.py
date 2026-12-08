import csv
from pathlib import Path
from statistics import median

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib import rc_context

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "rpph_results"
HASH_PHASES = ("hash_grs", "hash_pack", "hash_kernel", "hash_reduce")
EVAL_PHASES = ("eval_decode", "eval_check")
PLOT_STYLE = {
    "font.size": 16,
    "figure.titlesize": 18,
    "figure.titleweight": "bold",
    "axes.titlesize": 18,
    "axes.titleweight": "bold",
    "axes.titlepad": 12,
    "axes.labelsize": 18,
    "axes.labelpad": 8,
    "xtick.labelsize": 16,
    "ytick.labelsize": 16,
    "legend.fontsize": 16,
}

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


def new_plot(rows, columns, width, height):
    figure = Figure(figsize=(width, height), constrained_layout=True)
    FigureCanvasAgg(figure)
    return figure, figure.subplots(rows, columns).flat

def center_stacked_panels(figure):
    axes = figure.axes
    grid = axes[0].get_subplotspec().get_gridspec()
    if grid.ncols != 1:
        return
    #先让自动布局根据字号算出刻度和标签需要的空间。
    figure.canvas.draw()
    positions = [ax.get_position().frozen() for ax in axes]
    #左右都留出较宽一侧所需的空间，使绘图区对称。
    margin = max(max(pos.x0, 1.0 - pos.x1) for pos in positions)
    #固定布局，防止保存 PNG 时再次改变坐标轴的位置。
    figure.set_layout_engine("none")
    for ax, pos in zip(axes, positions):
        ax.set_position([margin, pos.y0, 1.0 - 2.0 * margin, pos.height])

def bars(ax, labels, first, second, title, unit, names=("SIS", "Module-SIS")):
    positions = list(range(len(labels)))
    ax.bar([i - 0.19 for i in positions], first, 0.38,
           label=names[0], color="#366EAA")
    ax.bar([i + 0.19 for i in positions], second, 0.38,
           label=names[1], color="#DD7F37")
    ax.set_xticks(positions, labels)
    ax.set_title(title)
    ax.set_ylabel(unit)
    ax.set_axisbelow(True)
    ax.grid(axis="y", alpha=0.2)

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

    cases = sorted({(int(r["D"]), int(r["N"]), int(r["k"])) for r in summary})
    labels = [f"D={d}\nN={degree}, k={k}" for d, degree, k in cases]
    lookup = {(int(r["D"]), int(r["N"]), r["stage"]): r for r in summary}
    width = max(8, len(cases) * 1.3)
    saved = []

    def save(figure, filename):
        figure.axes[0].legend()
        center_stacked_panels(figure)
        path = out / filename
        figure.savefig(path, dpi=180)

        payload = path.read_bytes()
        if not payload.startswith(b"\x89PNG\r\n\x1a\n"):
            raise OSError(f"Invalid PNG written: {path}")

        saved.append(path)
        print(f"[PLOT] Saved {path} ({len(payload)} bytes)", flush=True)
        display_png(payload)

    def time_bars(ax, rows, names, title):
        bars(
            ax, names, [float(r["sis_us"]) for r in rows],
            [float(r["module_us"]) for r in rows], title, "µs per call"
        )

    def memory(field, backend):
        return [
            median(
                int(r[field]) for r in space
                if (int(r["D"]), int(r["N"]), r["backend"]) == (d, n, backend)
            )
            for d, n, _ in cases
        ]

    fig, axes = new_plot(2, 1, width, 7)
    for ax, stage, title in zip(
        axes, ("hash_total", "eval_total"), ("Full Hash", "Full Eval")
    ):
        rows = [lookup[d, n, stage] for d, n, _ in cases]
        time_bars(ax, rows, labels, title)
    save(fig, "time.png")

    fig, axes = new_plot(2, 2, max(12, width * 1.6), 8)
    fields = (
        ("matrix_bytes", "Resident lattice matrix"),
        ("digest_packed_bytes", "Packed digest (theoretical)"),
        ("hash_peak_bytes", "Hash incremental tracked peak"),
        ("eval_peak_bytes", "Eval incremental tracked peak"),
    )
    for ax, (field, title) in zip(axes, fields):
        bars(
            ax, labels, memory(field, "SIS"),
            memory(field, "Module-SIS"), title, "bytes"
        )
        if field == "matrix_bytes":
            ax.set_yscale("log")
    save(fig, "space.png")

    for d, n, k in cases:
        fig, axes = new_plot(2, 1, 9, 7)
        fig.suptitle(f"D={d}, N={n}, k={k}")
        for ax, phases, title in zip(
            axes, (HASH_PHASES, EVAL_PHASES),
            ("Isolated Hash phases", "Isolated Eval phases")
        ):
            rows = [lookup[d, n, s] for s in phases if (d, n, s) in lookup]
            time_bars(ax, rows, [row["stage"] for row in rows], title)
        save(fig, f"modules_D{d}_N{n}.png")

    alternatives = (
        ("hash_kernel", "hash_kernel_batched", "Second-branch kernel"),
        ("hash_total", "hash_total_batched", "Full Hash"),
    )
    has_batched = all(
        (d, n, stage) in lookup
        for d, n, _ in cases
        for direct, batched, _ in alternatives
        for stage in (direct, batched)
    )

    if has_batched:
        names = ("Module-SIS direct", "Module-SIS batched")
        module_rows = [r for r in space if r["backend"] == "Module-SIS"]
        has_peak = bool(module_rows) and all(
            r.get("hash_batched_peak_bytes") not in (None, "")
            for r in module_rows
        )
        fig, axes = new_plot(3 if has_peak else 2, 1, width, 9 if has_peak else 7)

        for direct, batched, title in alternatives:
            bars(
                next(axes), labels,
                [float(lookup[d, n, direct]["module_us"]) for d, n, _ in cases],
                [float(lookup[d, n, batched]["module_us"]) for d, n, _ in cases],
                title, "µs per call", names,
            )
        if has_peak:
            bars(
                next(axes), labels, memory("hash_peak_bytes", "Module-SIS"),
                memory("hash_batched_peak_bytes", "Module-SIS"),
                "Hash incremental tracked peak", "bytes", names,
            )
        save(fig, "module_kernel_ablation.png")

    print(f"[PLOT] Completed: {len(saved)} PNG files.", flush=True)
    return saved


if __name__ == "__main__":
    plot_results(DEFAULT_OUTPUT)
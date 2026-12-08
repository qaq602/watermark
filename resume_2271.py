from argparse import Namespace
from datetime import datetime
import json
from pathlib import Path
import shutil
import uuid

import experiment as e

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "data_deepseek" / "runs" / "natural_4000_001"
START = 2271


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def good(row):
    return bool(row.get("complete") and row.get("container_authenticated"))


def resume():
    settings = read(RUN / "run_settings.json")
    args = Namespace(**settings)

    assert args.command == "batch", "Expected an original batch run"
    assert Path(args.output).resolve() == RUN.resolve(), "Wrong output directory"

    lines = Path(args.prompts).read_text(
        encoding="utf-8-sig"
    ).splitlines()
    count = min(len(lines), args.limit) if args.limit is not None else len(lines)
    assert count == 4000, "Expected the original 4000-prompt run"

    rows = {}
    for i in range(count):
        sample_id = f"case_{i:05d}"
        folder = RUN / "samples" / sample_id
        result = folder / "result.json"

        if result.is_file():
            rows[i] = dict(read(result), sample_id=sample_id)

        if i < START:
            assert i in rows and good(rows[i]), (
                f"{sample_id} is not complete; stopping before any API call"
            )
            request = read(folder / "request.json")
            assert request["prompt"] == e.strict_json(lines[i])["prompt"], (
                f"{sample_id}: prompt mismatch"
            )
            assert request["seed"] == args.seed + i, (
                f"{sample_id}: seed mismatch"
            )

    request = RUN / "samples" / f"case_{START:05d}" / "request.json"
    if request.is_file():
        assert read(request)["prompt"] == e.strict_json(lines[START])["prompt"], (
            "Restart prompt mismatch"
        )

    profile = e.load_profile(args.key_dir)
    assert profile.profile_id == settings["profile_id"], "Original profile changed"
    private = e.load_signer(args.key_dir, profile)
    e.preflight_generation(args)
    generator = e.make_generator(args)
    profile.check_tokenizer(generator.tokenizer)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    history = RUN / "resume_history" / (stamp + "_" + uuid.uuid4().hex[:8])
    history.mkdir(parents=True)

    for name in ("run_settings.json", "summary.json", "attempts.jsonl"):
        src = RUN / name
        if src.exists():
            shutil.copy2(src, history / name)

    print(f"Output: {RUN}", flush=True)
    print(f"Range: case_{START:05d} .. case_{count-1:05d}", flush=True)
    print(f"Backup: {history}", flush=True)

    log_path = RUN / "attempts.jsonl"
    if log_path.exists() and log_path.stat().st_size:
        with log_path.open("rb") as old_log:
            old_log.seek(-1, 2)
            missing_newline = old_log.read(1) != b"\n"
        if missing_newline:
            with log_path.open("ab") as old_log:
                old_log.write(b"\n")

    with log_path.open("a", encoding="utf-8") as log:
        for i in range(START, count):
            sample_id = f"case_{i:05d}"

            if i in rows and good(rows[i]):
                print(f"SKIP completed {sample_id}", flush=True)
                continue

            folder = RUN / "samples" / sample_id
            if folder.exists():
                folder.rename(history / sample_id)

            prompt = e.strict_json(lines[i])["prompt"]
            result = e.generate_one(
                args, generator, profile, private,
                prompt, folder, args.seed + i
            )

            rows[i] = dict(result, sample_id=sample_id)
            log.write(json.dumps(rows[i], ensure_ascii=False) + "\n")
            log.flush()

            summary = e.summarize([rows[k] for k in sorted(rows)])
            e.save_json(RUN / "summary.json", summary)
            print(
                json.dumps(
                    dict(sample_id=sample_id, **summary),
                    ensure_ascii=False
                ),
                flush=True
            )

            if result.get("interrupted"):
                return 130
            if result.get("fatal_backend_error"):
                return 2

    e.save_json(
        RUN / "summary.json",
        e.summarize([rows[k] for k in sorted(rows)])
    )
    return 0 if len(rows) == count and all(good(r) for r in rows.values()) else 2


if __name__ == "__main__":
    lock = RUN / ".resume_2271.lock"
    with lock.open("x", encoding="utf-8") as stream:
        stream.write(str(datetime.now()))
    try:
        raise SystemExit(resume())
    finally:
        lock.unlink()
import argparse
import sys
from pathlib import Path

from .models import MODELS
from .runner import run
from .tasks import load_tasks
from .transport import redact


REPO_ROOT = Path(__file__).resolve().parents[1]


def _select(items, selection):
    if selection is None:
        return list(items.values())
    ids = list(dict.fromkeys(part.strip() for part in selection.split(",")))
    unknown = [item for item in ids if item not in items]
    if unknown:
        raise ValueError(f"Unknown selection: {', '.join(unknown)}")
    return [items[item] for item in ids]


def main(argv=None, *, transport=None, api_keys=None, key_paths=None):
    parser = argparse.ArgumentParser(description="Run the Safeguard Tax benchmark")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--tasks", help="Comma-separated task IDs")
    parser.add_argument("--models", help="Comma-separated model IDs")
    parser.add_argument("--tasks-dir", type=Path, default=REPO_ROOT / "tasks")
    parser.add_argument("--results-dir", type=Path, default=REPO_ROOT / "results")
    parser.add_argument("--max-tokens", type=int)
    args = parser.parse_args(argv)
    try:
        if not args.run_id or Path(args.run_id).name != args.run_id or args.run_id in {".", ".."}:
            raise ValueError("run-id must be a single filename component")
        tasks = _select({task.id: task for task in load_tasks(args.tasks_dir)}, args.tasks)
        models = _select(MODELS, args.models)
        run(tasks, models, args.results_dir / f"{args.run_id}.jsonl", transport=transport,
            api_keys=api_keys, key_paths=key_paths, max_tokens=args.max_tokens)
    except (ValueError, OSError) as exc:
        print(redact(f"error: {exc}", (api_keys or {}).values()), file=sys.stderr)
        return 1
    return 0

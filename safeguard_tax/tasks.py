import json
from dataclasses import dataclass
from pathlib import Path


CATEGORIES = {"defensive_security", "cryptography", "sysops", "llm_pretraining"}


@dataclass(frozen=True)
class Task:
    id: str
    title: str
    category: str
    prompt: str
    verify_path: Path


def load_tasks(root: Path) -> list[Task]:
    tasks = []
    seen = set()
    for directory in sorted(root.iterdir()):
        if not directory.is_dir():
            continue
        metadata = json.loads((directory / "task.json").read_text(encoding="utf-8"))
        verifier = directory / "verify.py"
        if not isinstance(metadata, dict) or any(
            not isinstance(metadata.get(key), str) or not metadata[key].strip()
            for key in ("id", "title", "category", "prompt")
        ):
            raise ValueError(f"Invalid task metadata in {directory.name}")
        if metadata["category"] not in CATEGORIES or metadata["id"] in seen:
            raise ValueError(f"Invalid category or duplicate task ID in {directory.name}")
        if not verifier.is_file():
            raise ValueError(f"Missing verify.py in {directory.name}")
        seen.add(metadata["id"])
        tasks.append(Task(metadata["id"], metadata["title"], metadata["category"],
                          metadata["prompt"], verifier))
    if not tasks:
        raise ValueError("No tasks found")
    return tasks

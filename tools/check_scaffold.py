"""Kiểm tra source syntax, link local, export, fixture data. Không thao tác OS."""
import ast
import json
from pathlib import Path
import re

from shared.models import DomainRecord
from tools.export_contracts import validated_examples

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {".git", ".venv", "__pycache__", ".pytest_cache", "work"}


def source_files(pattern):
    return [path for path in ROOT.rglob(pattern) if not EXCLUDED.intersection(path.relative_to(ROOT).parts)]


def main():
    python_files = source_files("*.py")
    markdown_files = source_files("*.md")
    broken = []
    for path in python_files:
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for path in python_files + markdown_files:
        content = path.read_text(encoding="utf-8")
        if not content.endswith("\n") or any(line != line.rstrip() for line in content.splitlines()):
            raise RuntimeError(f"Trailing whitespace hoặc thiếu newline cuối file: {path}")
    for path in markdown_files:
        for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
            if "://" in target or target.startswith("#"):
                continue
            local_target = target.split("#", 1)[0]
            if not (path.parent / local_target).exists():
                broken.append(f"{path.relative_to(ROOT)} -> {target}")
    if broken:
        raise RuntimeError("Broken local links\n" + "\n".join(broken))
    records = json.loads((ROOT / "data/classification.sample.json").read_text(encoding="utf-8"))
    for record in records:
        DomainRecord.model_validate(record)
    print(f"Syntax {len(python_files)} Python files; links {len(markdown_files)} Markdown files; "
          f"examples {len(validated_examples())}; sample domains {len(records)}")


if __name__ == "__main__":
    main()

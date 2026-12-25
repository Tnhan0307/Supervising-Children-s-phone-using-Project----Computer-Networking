"""Install the web demo dependencies declared by the project."""

from pathlib import Path
import subprocess
import sys
import tomllib


def main():
    project_file = Path(__file__).resolve().parents[1] / "pyproject.toml"
    with project_file.open("rb") as config:
        dependencies = tomllib.load(config)["project"]["dependencies"]
    return subprocess.call([
        sys.executable,
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--only-binary=:all:",
        *dependencies,
    ])


if __name__ == "__main__":
    raise SystemExit(main())

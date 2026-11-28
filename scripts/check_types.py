"""Type-check the public Python API and its typed implementations."""

import subprocess
import sys
from pathlib import Path


def main() -> int:
    package = Path("python/oxcrypto")
    sources = sorted(
        [*package.rglob("*.pyi")]
        + [
            file
            for file in package.rglob("*.py")
            if not file.with_suffix(".pyi").exists()
        ]
        + [Path("tests/typing_contract.py")]
    )
    commands = {
        "pyrefly": ["pyrefly", "check"],
        "pyright": ["pyright"],
        "ty": ["ty", "check", "--error", "all"],
    }
    command = commands[sys.argv[1]]
    return subprocess.run([*command, *map(str, sources)], check=False).returncode


if __name__ == "__main__":
    sys.exit(main())

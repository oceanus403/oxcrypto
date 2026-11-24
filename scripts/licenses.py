"""Compute and apply distribution-specific SPDX metadata (PEP 639, PEP 643).

The sdist only contains oxcrypto's own sources, so it keeps the project
expression. Wheels statically link Rust crates, so their License-Expression
is the conjunction of every linked crate's upstream expression.

Usage:
    python scripts/licenses.py expression
    python scripts/licenses.py finalize DIST_DIR
    python scripts/licenses.py check DIST_DIR
"""

import email.parser
import io
import json
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import zipfile

PROJECT = "MIT OR Apache-2.0"
WHEEL_TOOL = "wheel==0.45.1"
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
]
DYNAMIC = ["License-Expression"]


def linked_licenses(target):
    metadata = json.loads(
        subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--filter-platform",
                target,
            ]
        )
    )
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    root = metadata["resolve"]["root"]
    seen, stack = set(), [root]
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        for dep in nodes[node]["deps"]:
            package = packages[dep["pkg"]]
            normal = any(kind["kind"] is None for kind in dep["dep_kinds"])
            proc_macro = any("proc-macro" in t["kind"] for t in package["targets"])
            if normal and not proc_macro:
                stack.append(dep["pkg"])
    seen.discard(root)
    for node in seen:
        license = packages[node]["license"]
        if not license:
            sys.exit(f"{packages[node]['name']} has no SPDX license")
        # Cargo's deprecated `MIT/Apache-2.0` form means OR and is not valid SPDX.
        yield " OR ".join(part.strip() for part in license.split("/"))


def expression():
    terms = {frozenset(PROJECT.split(" OR ")): PROJECT}
    for target in TARGETS:
        for license in linked_licenses(target):
            if "(" in license or " AND " in license:
                key = frozenset([license])
            else:
                key = frozenset(license.split(" OR "))
            terms.setdefault(key, license)
    first, *rest = terms.values()
    return " AND ".join(f"({term})" for term in [first, *sorted(rest)])


def finalize(dist):
    wheel_expression = expression()
    for wheel in dist.glob("*.whl"):
        with tempfile.TemporaryDirectory() as tmp:
            run_wheel("unpack", "-d", tmp, str(wheel))
            (unpacked,) = pathlib.Path(tmp).iterdir()
            (metadata,) = unpacked.glob("*.dist-info/METADATA")
            metadata.write_text(
                set_field(metadata.read_text(), "License-Expression", wheel_expression)
            )
            wheel.unlink()
            run_wheel("pack", "-d", str(dist), str(unpacked))
    for sdist in dist.glob("*.tar.gz"):
        mark_dynamic(sdist)


def run_wheel(*args):
    subprocess.run(
        ["uv", "tool", "run", "--quiet", "--from", WHEEL_TOOL, "wheel", *args],
        check=True,
    )


def set_field(text, name, value):
    head, sep, body = text.partition("\n\n")
    lines = [line for line in head.splitlines() if not line.startswith(f"{name}:")]
    lines.append(f"{name}: {value}")
    return "\n".join(lines) + sep + body


def mark_dynamic(sdist):
    members = []
    with tarfile.open(sdist) as archive:
        for member in archive.getmembers():
            data = archive.extractfile(member).read() if member.isfile() else None
            if (
                data is not None
                and member.name.count("/") == 1
                and member.name.endswith("/PKG-INFO")
            ):
                text = data.decode()
                head, sep, body = text.partition("\n\n")
                lines = head.splitlines()
                for field in DYNAMIC:
                    if f"Dynamic: {field}" not in lines:
                        lines.append(f"Dynamic: {field}")
                data = ("\n".join(lines) + sep + body).encode()
                member.size = len(data)
            members.append((member, data))
    with tarfile.open(sdist, "w:gz") as archive:
        for member, data in members:
            archive.addfile(member, io.BytesIO(data) if data is not None else None)


def read_metadata(text):
    return email.parser.Parser().parsestr(text)


def check(dist):
    wheel_expression = expression()
    files = {"LICENSE-MIT", "LICENSE-APACHE", "THIRD_PARTY_LICENSES.md"}
    sdists = list(dist.glob("*.tar.gz"))
    wheels = list(dist.glob("*.whl"))
    if not sdists and not wheels:
        sys.exit(f"no distributions in {dist}")
    for sdist in sdists:
        with tarfile.open(sdist) as archive:
            names = archive.getnames()
            (pkg_info,) = [
                n for n in names if n.count("/") == 1 and n.endswith("/PKG-INFO")
            ]
            metadata = read_metadata(archive.extractfile(pkg_info).read().decode())
        top = {n.split("/", 1)[1] for n in names if n.count("/") == 1}
        expect(
            metadata["License-Expression"] == PROJECT,
            f"{sdist.name}: License-Expression",
        )
        expect(
            set(metadata.get_all("Dynamic") or []) >= set(DYNAMIC),
            f"{sdist.name}: Dynamic",
        )
        expect(
            set(metadata.get_all("License-File") or []) == files,
            f"{sdist.name}: License-File",
        )
        expect(files <= top, f"{sdist.name}: license files missing")
    for wheel in wheels:
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist()
            (metadata_name,) = [n for n in names if n.endswith(".dist-info/METADATA")]
            metadata = read_metadata(archive.read(metadata_name).decode())
        licenses = {
            n.rsplit("/licenses/", 1)[1] for n in names if ".dist-info/licenses/" in n
        }
        expect(
            metadata["License-Expression"] == wheel_expression,
            f"{wheel.name}: License-Expression",
        )
        expect(
            set(metadata.get_all("License-File") or []) == files,
            f"{wheel.name}: License-File",
        )
        expect(licenses == files, f"{wheel.name}: license files missing")
    print(f"ok: {len(sdists)} sdist(s), {len(wheels)} wheel(s)")


def expect(condition, message):
    if not condition:
        sys.exit(f"license metadata check failed: {message}")


if __name__ == "__main__":
    command, *args = sys.argv[1:] or ["expression"]
    if command == "expression":
        print(expression())
    elif command in {"finalize", "check"}:
        {"finalize": finalize, "check": check}[command](pathlib.Path(args[0]))
    else:
        sys.exit(__doc__)

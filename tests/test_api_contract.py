from ast import FunctionDef, Name, parse, walk
from pathlib import Path

import oxcrypto


def test_verify_returns_bool_in_public_stubs():
    package = Path(oxcrypto.__file__).parent
    signatures = [
        (stub.relative_to(package), node)
        for stub in package.rglob("*.pyi")
        for node in walk(parse(stub.read_text(encoding="utf-8"), filename=str(stub)))
        if isinstance(node, FunctionDef)
        and node.name in {"verify", "verify0", "verify1"}
    ]

    assert signatures
    mismatches = [
        f"{stub}:{node.lineno} {node.name}"
        for stub, node in signatures
        if not isinstance(node.returns, Name) or node.returns.id != "bool"
    ]
    assert mismatches == []

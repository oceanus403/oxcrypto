"""Generate Fumadocs hash references from Python module docs and type stubs."""

import ast
import json
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1]
MODULES = DOCS.parent / "python" / "oxcrypto" / "hash"
PAGES = DOCS / "content" / "docs" / "hashes"
TITLES = {
    "ascon_hash256": "Ascon-Hash256",
    "bao": "Bao",
    "bash_hash": "Bash",
    "belt_hash": "BelT",
    "groestl": "Grøstl",
    "kupyna": "Kupyna",
    "sha1": "SHA-1",
    "sha1_checked": "Collision-checked SHA-1",
    "sha2": "SHA-2",
    "sha3": "SHA-3",
    "tiger": "Tiger",
    "whirlpool": "Whirlpool",
}
EXAMPLE_VARIANTS = {
    "blake2": "BLAKE2B256",
    "keccak": "KECCAK256",
    "sha2": "SHA256",
    "sha3": "SHA3_256",
}
EXAMPLES = {
    "bao": [
        "from oxcrypto.hash.bao import BAO",
        "",
        "algorithm = BAO.BAO",
        'data = b"hello" * 1000',
        "encoded, root = algorithm.encode(data)",
        "assert algorithm.decode(encoded, root) == data",
        "piece = algorithm.extract_slice(encoded, start=1024, length=10)",
        "assert algorithm.decode_slice(piece, root, start=1024, length=10) == data[1024:1034]",
        "",
        "encoder = algorithm.new()",
        "for chunk in (data[:2000], data[2000:]):",
        "    encoder.update(chunk)",
        "assert encoder.finalize() == (encoded, root)",
    ],
}
PRIMARY_HASHES = {"sha2", "sha3", "blake2", "blake3", "ascon_hash256", "keccak"}
LEGACY_HASHES = {"md2", "md4", "md5", "sha1", "sha1_checked"}


def generate(stub: Path) -> None:
    name = stub.stem
    module = ast.parse(stub.with_suffix(".py").read_text(encoding="utf-8"))
    docstring = ast.get_docstring(module)
    description, *notes = docstring.split("\n\n")

    classes = {
        node.name: node
        for node in ast.parse(stub.read_text(encoding="utf-8")).body
        if isinstance(node, ast.ClassDef)
    }
    selector = next(cls for cls in classes.values() if cls.name.isupper())
    variants = [
        node.target.id
        for node in selector.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.annotation, ast.Subscript)
        and ast.unparse(node.annotation.value) == "ClassVar"
    ]
    variant = EXAMPLE_VARIANTS.get(name, variants[0])
    methods = [
        f"{node.name}({ast.unparse(node.args)}) -> {ast.unparse(node.returns)}"
        for node in selector.body
        if isinstance(node, ast.FunctionDef)
    ]
    methods += [
        f"{cls.name}.{node.name}({ast.unparse(node.args)}) -> {ast.unparse(node.returns)}"
        for cls in classes.values()
        if cls is not selector
        for node in cls.body
        if isinstance(node, ast.FunctionDef) and not node.decorator_list
    ]
    example = [
        f"from oxcrypto.hash.{name} import {selector.name}",
        "",
        f"algorithm = {selector.name}.{variant}",
        'digest = algorithm.digest(b"hello")',
        'assert digest == algorithm.digest_chunks([b"he", b"llo"])',
        "",
        "hasher = algorithm.new()",
        'hasher.update(b"he")',
        'hasher.update(b"llo")',
        "assert hasher.digest() == digest",
        "print(digest.hex())",
    ]
    example = EXAMPLES.get(name, example)
    if "CollisionResult" in classes:
        example += [
            "",
            'result = algorithm.try_digest(b"hello")',
            "assert result.status == 'ok'",
            "assert result.digest == digest",
        ]
        notes.append(
            "`try_digest` and `try_digest_chunks` return a `CollisionResult` "
            "with `digest`, `status`, and `has_collision`."
        )
    if name == "keccak":
        notes.append("`KECCAK256_FULL` returns the 200-byte Keccak state.")

    page = [
        "---",
        f"title: {json.dumps(TITLES.get(name, selector.name), ensure_ascii=False)}",
        f"description: {json.dumps(description, ensure_ascii=False)}",
        "---",
        "",
        "\n\n".join(notes),
        "",
        "## Example",
        "",
        "```python",
        *example,
        "```",
        "",
        "## Variants",
        "",
        *(f"- `{selector.name}.{member}`" for member in variants),
        "",
        "## Methods",
        "",
        "```python",
        *methods,
        "```",
        "",
    ]
    directory = PAGES
    if name in LEGACY_HASHES:
        directory /= "(legacy)"
    elif name not in PRIMARY_HASHES:
        directory /= "(protocol)"
    (directory / f"{name}.mdx").write_text("\n".join(page), encoding="utf-8")


for stub in sorted(MODULES.glob("[!_]*.pyi")):
    generate(stub)

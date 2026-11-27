from ast import ClassDef, FunctionDef, Name, parse, walk
from importlib import import_module
from inspect import Parameter, getattr_static, signature
from pathlib import Path
from typing import get_args, get_origin

import oxcrypto
from oxcrypto.cose.key import COSE_KEY
from oxcrypto.jose.jwk import JWK
from oxcrypto.signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def test_key_codec_runtime_type_parameters():
    for codec in (JWK, COSE_KEY):
        alias = codec[Ed25519PrivateKey, Ed25519PublicKey]
        assert get_origin(alias) is codec
        assert get_args(alias) == (Ed25519PrivateKey, Ed25519PublicKey)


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


def test_public_members_match_stubs():
    package = Path(oxcrypto.__file__).parent
    mismatches = []
    for stub in sorted(package.rglob("*.pyi")):
        parts = stub.relative_to(package).with_suffix("").parts
        parts = tuple(part for part in parts if part != "__init__")
        if any(part.startswith("_") for part in parts):
            continue
        module = import_module(".".join(("oxcrypto", *parts)))
        tree = parse(stub.read_text(encoding="utf-8"), filename=str(stub))
        classes = [
            (getattr(module, node.name, None), node.body)
            for node in tree.body
            if isinstance(node, ClassDef) and not node.name.startswith("_")
        ]
        for owner, nodes in [(module, tree.body), *classes]:
            for node in nodes:
                if not isinstance(node, FunctionDef) or node.name.startswith("_"):
                    continue
                if any(
                    isinstance(decorator, Name) and decorator.id == "property"
                    for decorator in node.decorator_list
                ):
                    descriptor = getattr_static(owner, node.name)
                    assert hasattr(type(descriptor), "__get__") and not callable(
                        descriptor
                    ), f"{stub.relative_to(package)}:{node.lineno} {node.name}"
                    continue
                method = getattr(owner, node.name)
                args = node.args
                positional = args.posonlyargs + args.args
                optional = {
                    arg.arg
                    for arg in positional[len(positional) - len(args.defaults) :]
                } | {
                    arg.arg
                    for arg, default in zip(
                        args.kwonlyargs, args.kw_defaults, strict=True
                    )
                    if default is not None
                }
                expected = [
                    (arg.arg, kind, arg.arg in optional)
                    for group, kind in (
                        (args.posonlyargs, Parameter.POSITIONAL_ONLY),
                        (args.args, Parameter.POSITIONAL_OR_KEYWORD),
                        (
                            (args.vararg,) if args.vararg else (),
                            Parameter.VAR_POSITIONAL,
                        ),
                        (args.kwonlyargs, Parameter.KEYWORD_ONLY),
                        ((args.kwarg,) if args.kwarg else (), Parameter.VAR_KEYWORD),
                    )
                    for arg in group
                    if arg.arg not in {"self", "cls"}
                ]
                actual = [
                    (arg.name, arg.kind, arg.default is not Parameter.empty)
                    for arg in signature(method).parameters.values()
                    if arg.name not in {"self", "cls"}
                ]
                if actual != expected:
                    mismatches.append(
                        (stub.relative_to(package), node.lineno, expected, actual)
                    )

    assert mismatches == []

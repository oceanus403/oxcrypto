import copy
import pickle
from ast import AnnAssign, ClassDef, FunctionDef, Name, parse, walk
from importlib import import_module
from inspect import Parameter, getattr_static, signature
from pathlib import Path
from typing import get_args, get_origin

import oxcrypto
import pytest
from oxcrypto import SecretBytes
from oxcrypto.aead.aes_gcm import AES_GCM
from oxcrypto.aead.aes_siv import AES_SIV
from oxcrypto.cipher.aes import AES
from oxcrypto.cipher.cbc import CBC
from oxcrypto.cose.key import COSE_KEY
from oxcrypto.exchange.bign import BIGN
from oxcrypto.exchange.ecdh import ECDH
from oxcrypto.exchange.x448 import X448
from oxcrypto.exchange.x25519 import X25519
from oxcrypto.hash.bao import BAO
from oxcrypto.hash.sha2 import SHA2
from oxcrypto.hd.bip32 import BIP32
from oxcrypto.hpke import KEM
from oxcrypto.jose.jwk import JWK
from oxcrypto.kem.ml_kem import ML_KEM
from oxcrypto.mac.hmac import HMAC
from oxcrypto.nacl.crypto_box import CRYPTO_BOX
from oxcrypto.oprf.poprf import POPRF
from oxcrypto.signature.blind_rsa import BLIND_RSA
from oxcrypto.signature.bls import BLS
from oxcrypto.signature.dsa import DSA
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed448 import ED448
from oxcrypto.signature.ed25519 import ED25519, Ed25519PrivateKey, Ed25519PublicKey
from oxcrypto.signature.fn_dsa import FN_DSA
from oxcrypto.signature.ml_dsa import ML_DSA
from oxcrypto.signature.rsa import RSA
from oxcrypto.signature.schnorr import SCHNORR
from oxcrypto.signature.sr25519 import SR25519
from oxcrypto.signature.xmss import XMSS
from oxcrypto.stream.chacha20 import CHACHA
from oxcrypto.vrf.ecvrf import ECVRF
from oxcrypto.xof.shake import SHAKE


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


def test_hashability_matches_stubs():
    package = Path(oxcrypto.__file__).parent
    mismatches = []
    for stub in sorted(package.rglob("*.pyi")):
        parts = stub.relative_to(package).with_suffix("").parts
        parts = tuple(part for part in parts if part != "__init__")
        if any(part.startswith("_") for part in parts):
            continue
        module = import_module(".".join(("oxcrypto", *parts)))
        for node in parse(stub.read_text(encoding="utf-8")).body:
            if not isinstance(node, ClassDef):
                continue
            # `__hash__: ClassVar[None]` marks an unhashable class.
            unhashable = any(
                isinstance(n, AnnAssign)
                and isinstance(n.target, Name)
                and n.target.id == "__hash__"
                for n in node.body
            )
            owner = getattr(module, node.name)
            if (owner.__hash__ is None) != unhashable:
                mismatches.append(f"{stub.relative_to(package)} {node.name}")

    assert mismatches == []


def test_equal_public_keys_hash_alike():
    for algorithm in (
        BIGN.P256,
        BLS.MIN_PK,
        DSA.DSA,
        ECDH.P256,
        ECDSA.P256,
        ECVRF.RISTRETTO255_SHA512,
        ED448.ED448,
        ED25519.ED25519,
        FN_DSA.FN_DSA_512,
        KEM.DHKEM_X25519_HKDF_SHA256,
        CRYPTO_BOX.XSALSA20POLY1305,
        SCHNORR.BIP340,
        SR25519.SR25519,
        X448.X448,
        X25519.X25519,
    ):
        key = algorithm.generate()
        assert key != algorithm.generate()
        assert len({key.public_key(), key.public_key()}) == 1


def selectors():
    package = Path(oxcrypto.__file__).parent
    for stub in sorted(package.rglob("*.pyi")):
        parts = stub.relative_to(package).with_suffix("").parts
        parts = tuple(part for part in parts if part != "__init__")
        if any(part.startswith("_") for part in parts):
            continue
        for value in vars(import_module(".".join(("oxcrypto", *parts)))).values():
            if isinstance(value, type) and value.__module__.startswith("oxcrypto"):
                yield from (v for v in vars(value).values() if type(v) is value)


def test_selectors_copy_and_pickle():
    found = list(selectors())
    assert found
    for selector in found:
        for clone in (
            copy.copy(selector),
            copy.deepcopy(selector),
            pickle.loads(pickle.dumps(selector)),
        ):
            assert clone == selector


@pytest.mark.parametrize(
    "key",
    [
        ED25519.ED25519PH.generate(),
        BLIND_RSA.SHA384_PSS_DETERMINISTIC.generate(bits=2048),
        BIP32.SECP256K1.load_seed(bytes(32)),
        BLS.MIN_PK.generate(),
        CRYPTO_BOX.XSALSA20POLY1305.generate(),
        DSA.DSA.generate(),
        ECDH.P256.generate(),
        ECDSA.P256.generate(),
        ECVRF.RISTRETTO255_SHA512.generate(),
        KEM.X_WING.generate(),
        ML_DSA.ML_DSA_44.generate(),
        ML_KEM.ML_KEM_512.generate(),
        POPRF.P256_SHA256.generate(),
        RSA.generate(bits=2048),
        SR25519.SR25519.generate(),
        X25519.X25519.generate(),
        XMSS.XMSS_SHA2_10_256.generate(),
    ],
    ids=lambda key: type(key).__name__,
)
def test_only_public_keys_copy_and_pickle(key):
    public = key.public_key()
    for clone in (
        copy.copy(public),
        copy.deepcopy(public),
        pickle.loads(pickle.dumps(public)),
    ):
        assert type(clone) is type(public)
        assert clone == public
        assert hash(clone) == hash(public)
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            operation(key)


def test_bulk_data_accepts_any_contiguous_buffer():
    data = bytes(range(64))
    keyed = AES_GCM.AES256.from_bytes(bytes(32))
    nonce = bytes(12)
    sealed = keyed.encrypt(nonce, data, associated_data=data)
    siv = AES_SIV.AES128.from_bytes(bytes(32))
    stream = CHACHA.CHACHA20.from_bytes(bytes(32))
    block = AES.AES128.from_bytes(bytes(16))
    mac = HMAC.SHA256.from_bytes(bytes(32))
    signer = ED25519.ED25519.generate()
    signature = signer.sign(data)
    for wrap in (bytearray, memoryview, lambda b: memoryview(bytearray(b))):
        view = wrap(data)
        assert SHA2.SHA256.digest(view) == SHA2.SHA256.digest(data)
        assert SHA2.SHA256.digest_chunks([view]) == SHA2.SHA256.digest(data)
        assert SHAKE.SHAKE128.digest(view, 8) == SHAKE.SHAKE128.digest(data, 8)
        assert BAO.BAO.encode(view) == BAO.BAO.encode(data)
        assert mac.mac(view) == mac.mac(data)
        assert keyed.encrypt(nonce, view, associated_data=view) == sealed
        assert keyed.decrypt(nonce, wrap(sealed), associated_data=view) == data
        assert siv.encrypt(view, associated_data=[view]) == siv.encrypt(
            data, associated_data=[data]
        )
        assert stream.apply_keystream(nonce, view) == stream.apply_keystream(
            nonce, data
        )
        assert CBC.CBC.encrypt(block, view, iv=bytes(16)) == CBC.CBC.encrypt(
            block, data, iv=bytes(16)
        )
        assert signer.sign(view) == signature
        assert signer.public_key().verify(signature, view)
        secret = SecretBytes.from_bytes(wrap(bytes(32)))
        assert (
            AES_GCM.AES256.from_secret(secret).encrypt(
                nonce, data, associated_data=data
            )
            == sealed
        )
    for bad in (memoryview(data)[::2], "text", 1, None):
        with pytest.raises(TypeError):
            SHA2.SHA256.digest(bad)
        with pytest.raises(TypeError):
            SecretBytes.from_bytes(bad)


def test_hash_selectors_describe_their_default_state():
    described = [
        s
        for s in selectors()
        if type(s).__module__.startswith("oxcrypto.hash.") and hasattr(s, "digest")
    ]
    assert described
    for selector in described:
        state = selector.new()
        assert (selector.name, selector.digest_size, selector.block_size) == (
            state.name,
            state.digest_size,
            state.block_size,
        )
        assert len(selector.digest(b"")) == selector.digest_size

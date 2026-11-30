import base64
import json
from hashlib import sha256
from pathlib import Path

import pytest
from oxcrypto import InvalidTag, SecretBytes
from oxcrypto.exchange.ecdh import ECDH
from oxcrypto.exchange.x448 import X448
from oxcrypto.jose import jwt
from oxcrypto.jose.jwe import JWE, JWE_ENC
from oxcrypto.jose.jwk import JWK
from oxcrypto.jose.jws import JWS, unverified_header
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed448 import ED448
from oxcrypto.signature.ml_dsa import ML_DSA
from oxcrypto.signature.rsa import RSA

DATA = Path(__file__).parents[1] / "data"


def pair(key):
    return key, key.public_key()


def load(family, name):
    return json.loads((DATA / family / name).read_text(encoding="utf-8"))


# Vectors: RFC 7515 Appendix A, RFC 8037 Appendix A and RFC 7516 Appendix A.
RFC = load("jose", "rfc.json")
JWK_FOR = {"oct": JWK.OCT, "RSA": JWK.RSA, "EC": JWK.ECDSA, "OKP": JWK.ED25519}
SECRET = b"k" * 64
RSA_KEY = RSA.generate(bits=2048)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forge(header, payload=b"{}", signature=b""):
    return ".".join([b64(json.dumps(header).encode()), b64(payload), b64(signature)])


def private(vector):
    return JWK_FOR[vector["key"]["kty"]].load_private(json.dumps(vector["key"]))


@pytest.mark.parametrize("vector", RFC["jws"], ids=lambda v: v["source"])
def test_jws_vectors(vector):
    algorithm = getattr(JWS, vector["alg"])
    key = private(vector)
    public = key if isinstance(key, bytes) else key.public_key()
    assert algorithm.verify(vector["token"], public) is True
    header, payload, signature = vector["token"].split(".")
    assert algorithm.verify(f"{header}.{payload}x.{signature}", public) is False
    if vector["alg"] in ("HS256", "RS256", "EDDSA"):
        resigned = JWS.HS256 if vector["alg"] == "HS256" else algorithm
        assert resigned.verify(
            algorithm.sign(algorithm.decode(vector["token"], public), key), public
        )
    if vector["alg"] == "EDDSA":
        assert (
            algorithm.sign(algorithm.decode(vector["token"], public), key)
            == vector["token"]
        )
        assert JWK.ED25519.thumbprint(public) == vector["thumbprint"]


@pytest.mark.parametrize("vector", RFC["jwe"], ids=lambda v: v["source"])
def test_jwe_vectors(vector):
    algorithm, enc = getattr(JWE, vector["alg"]), getattr(JWE_ENC, vector["enc"])
    key = private(vector)
    assert (
        algorithm.decrypt(vector["token"], key, enc=enc) == vector["plaintext"].encode()
    )
    parts = vector["token"].split(".")
    parts[4] = parts[4][:-2] + ("AA" if parts[4][-2:] != "AA" else "BA")
    with pytest.raises(InvalidTag):
        algorithm.decrypt(".".join(parts), key, enc=enc)


@pytest.mark.parametrize("alg", ["none", "None", "NONE"])
def test_alg_none_rejected(alg):
    token = forge({"alg": alg}, b'{"sub":"x"}')
    with pytest.raises(InvalidTag, match="alg none"):
        JWS.HS256.decode(token, SECRET)
    assert JWS.HS256.verify(token, SECRET) is False
    with pytest.raises(InvalidTag):
        jwt.decode(token, SECRET, algorithm=JWS.HS256)


def test_hmac_with_public_key_confusion():
    # A token MACed with the public key's JWK bytes must not verify as RS256 or HS256.
    public = RSA_KEY.public_key()
    forged = JWS.HS256.sign(b"{}", JWK.RSA.dump(public).encode())
    assert JWS.RS256.verify(forged, public) is False
    with pytest.raises(TypeError):
        JWS.HS256.verify(forged, public)
    with pytest.raises(InvalidTag, match="not the expected"):
        JWS.RS256.decode(forged, public)


def test_algorithm_must_match_selector():
    key = ECDSA.P256.generate()
    token = JWS.ES256.sign(b"x", key)
    assert JWS.ES384.verify(token, ECDSA.P384.generate().public_key()) is False
    with pytest.raises(ValueError, match="P-384"):
        JWS.ES384.verify(token, key.public_key())
    with pytest.raises(TypeError):
        JWS.ES256.verify(token, b"secret" * 8)
    assert (
        JWS.PS256.verify(JWS.RS256.sign(b"x", RSA_KEY), RSA_KEY.public_key()) is False
    )


def test_header_rules():
    token = JWS.HS512.sign(b"x", SECRET, header={"kid": "a"})
    assert unverified_header(token) == {"alg": "HS512", "kid": "a"}
    crit = forge({"alg": "HS512", "crit": ["exp"], "exp": 1})
    with pytest.raises(InvalidTag, match="critical"):
        JWS.HS512.decode(crit, SECRET)
    with pytest.raises(ValueError):
        JWS.HS512.sign(b"x", SECRET, header={"alg": "none"})
    with pytest.raises(ValueError, match="at least 64"):
        JWS.HS512.sign(b"x", b"short")
    with pytest.raises(InvalidTag, match="three segments"):
        JWS.HS256.decode("a.b", SECRET)
    assert JWS.HS256.verify("a.b", SECRET) is False
    with pytest.raises(ValueError, match="at least 32"):
        JWS.HS256.verify("a.b", b"short")


def test_eddsa_ed448():
    key = ED448.ED448.generate()
    token = JWS.EDDSA.sign(b"x", key)
    assert JWS.EDDSA.verify(token, key.public_key())
    assert (
        JWK.ED448.load_public(JWK.ED448.dump(key.public_key())).to_bytes()
        == key.public_key().to_bytes()
    )


@pytest.mark.parametrize(
    "enc",
    [
        JWE_ENC.A128CBC_HS256,
        JWE_ENC.A192CBC_HS384,
        JWE_ENC.A256CBC_HS512,
        JWE_ENC.A128GCM,
        JWE_ENC.A192GCM,
        JWE_ENC.A256GCM,
    ],
)
@pytest.mark.parametrize(
    ("alg", "encrypt_key", "decrypt_key"),
    [
        (JWE.RSA_OAEP_256, RSA_KEY.public_key(), RSA_KEY),
        (JWE.A192KW, bytes(24), bytes(24)),
        (JWE.A128GCMKW, bytes(16), bytes(16)),
        (JWE.PBES2_HS512_A256KW, b"password", b"password"),
        (JWE.ECDH_ES, *pair(ECDH.P521.generate())[::-1]),
        (JWE.ECDH_ES_A256KW, *pair(X448.X448.generate())[::-1]),
    ],
    ids=lambda v: getattr(v, "name", None),
)
def test_jwe_round_trip(alg, encrypt_key, decrypt_key, enc):
    token = alg.encrypt(b"message", encrypt_key, enc=enc, header={"kid": "1"})
    assert alg.decrypt(token, decrypt_key, enc=enc) == b"message"
    other = JWE_ENC.A256GCM if enc != JWE_ENC.A256GCM else JWE_ENC.A128GCM
    with pytest.raises(InvalidTag, match="enc"):
        alg.decrypt(token, decrypt_key, enc=other)


def test_jwe_ecdh_header_errors():
    private = ECDH.P256.generate()
    header = {"alg": "ECDH-ES", "enc": "A128GCM"}
    with pytest.raises(InvalidTag, match="epk"):
        JWE.ECDH_ES.decrypt(forge(header, b"") + "..", private, enc=JWE_ENC.A128GCM)

    peer = ECDH.P384.generate().public_key()
    header["epk"] = json.loads(JWK.ECDH.dump(peer))
    with pytest.raises(InvalidTag, match="different curve"):
        JWE.ECDH_ES.decrypt(forge(header, b"") + "..", private, enc=JWE_ENC.A128GCM)

    header["epk"] = json.loads(JWK.ECDH.dump(private.public_key()))
    header["apu"] = 1
    token = b64(json.dumps(header).encode()) + "...."
    with pytest.raises(InvalidTag, match="apu"):
        JWE.ECDH_ES.decrypt(token, private, enc=JWE_ENC.A128GCM)
    with pytest.raises(TypeError):
        JWE.ECDH_ES.decrypt(token, b"key", enc=JWE_ENC.A128GCM)


def test_jwe_rejections():
    with pytest.raises(InvalidTag, match="five segments"):
        JWE.DIR.decrypt("a.b", bytes(16), enc=JWE_ENC.A128GCM)
    with pytest.raises(InvalidTag, match="base64url"):
        JWE.DIR.decrypt("!....", bytes(16), enc=JWE_ENC.A128GCM)
    direct_header = {"alg": "dir", "enc": "A128GCM"}
    with pytest.raises(InvalidTag, match="empty encrypted key"):
        JWE.DIR.decrypt(forge(direct_header) + "..", bytes(16), enc=JWE_ENC.A128GCM)
    pbes2_header = {"alg": "PBES2-HS256+A128KW", "enc": "A128GCM", "p2c": 1}
    with pytest.raises(InvalidTag, match="p2s"):
        JWE.PBES2_HS256_A128KW.decrypt(
            forge(pbes2_header) + "..", b"pw", enc=JWE_ENC.A128GCM
        )
    pbes2_header["p2s"] = b64(bytes(8))
    with pytest.raises(InvalidTag, match="p2c"):
        JWE.PBES2_HS256_A128KW.decrypt(
            forge(pbes2_header) + "..", b"pw", enc=JWE_ENC.A128GCM
        )
    token = JWE.A128KW.encrypt(b"m", bytes(16), enc=JWE_ENC.A128GCM)
    with pytest.raises(InvalidTag, match="not the expected"):
        JWE.DIR.decrypt(token, bytes(16), enc=JWE_ENC.A128GCM)
    with pytest.raises(InvalidTag):
        JWE.A128KW.decrypt(token, bytes([1]) * 16, enc=JWE_ENC.A128GCM)
    with pytest.raises(ValueError, match="enc"):
        JWE.A128KW.encrypt(
            b"m", bytes(16), enc=JWE_ENC.A128GCM, header={"enc": "A256GCM"}
        )
    with pytest.raises(ValueError, match="p2c"):
        JWE.PBES2_HS256_A128KW.encrypt(
            b"m", b"pw", enc=JWE_ENC.A128GCM, header={"p2c": 10**7}
        )
    with pytest.raises(TypeError):
        JWE.RSA_OAEP.encrypt(b"m", RSA_KEY, enc=JWE_ENC.A128GCM)
    with pytest.raises(ValueError, match="16 bytes"):
        JWE.A128KW.encrypt(b"m", bytes(32), enc=JWE_ENC.A128GCM)
    none = forge({"alg": "none", "enc": "A128GCM"}) + ".x.y"
    with pytest.raises(InvalidTag, match="alg none"):
        JWE.DIR.decrypt(none, bytes(16), enc=JWE_ENC.A128GCM)


def test_jwk_round_trips():
    for selector, key in [
        (JWK.RSA, RSA_KEY),
        (JWK.ECDSA, ECDSA.P521.generate()),
        (JWK.ECDH, ECDH.P256.generate()),
        (JWK.X448, X448.X448.generate()),
    ]:
        text = selector.dump(key)
        assert selector.dump(selector.load_private(text)) == text
        public = selector.dump(key.public_key())
        assert "d" not in json.loads(public)
        assert selector.thumbprint(selector.load_public(public)) == selector.thumbprint(
            key.public_key()
        )
    assert JWK.OCT.load_private(JWK.OCT.dump(SECRET)) == SECRET
    with pytest.raises(ValueError):
        JWK.ECDSA.load_private(JWK.RSA.dump(RSA_KEY))
    with pytest.raises(ValueError):
        JWK.OCT.load_public(JWK.OCT.dump(SECRET))


def test_ml_dsa_keys_and_signatures():
    for name in ("ML_DSA_44", "ML_DSA_65", "ML_DSA_87"):
        key = getattr(ML_DSA, name).generate()
        public = key.public_key()
        algorithm = getattr(JWS, name)
        token = algorithm.sign(b"{}", key)
        assert algorithm.verify(token, public) is True
        assert algorithm.decode(token, public) == b"{}"
        assert unverified_header(token)["alg"] == name.replace("_", "-")
        signing_input, _, signature = token.rpartition(".")
        assert public.verify(
            base64.urlsafe_b64decode(signature + "=="), signing_input.encode()
        )
        fields = json.loads(JWK.ML_DSA.dump(key))
        assert fields == {
            "kty": "AKP",
            "alg": name.replace("_", "-"),
            "pub": b64(public.to_bytes()),
            "priv": b64(key.to_bytes()),
        }
        assert JWK.ML_DSA.load_private(json.dumps(fields)) == key
        assert JWK.ML_DSA.load_public(JWK.ML_DSA.dump(public)) == public
        members = {name: fields[name] for name in ("alg", "kty", "pub")}
        canonical = json.dumps(members, separators=(",", ":")).encode()
        assert JWK.ML_DSA.thumbprint(key) == b64(sha256(canonical).digest())
        for changes in ({"alg": "ES256"}, {"pub": ""}, {"priv": b64(bytes(32))}):
            with pytest.raises(ValueError):
                JWK.ML_DSA.load_private(json.dumps(fields | changes))
    with pytest.raises(ValueError):
        JWS.ML_DSA_44.sign(b"{}", ML_DSA.ML_DSA_65.generate())
    with pytest.raises(TypeError):
        JWS.ML_DSA_44.sign(b"{}", ED448.ED448.generate())


def test_jwk_symmetric_secrets():
    secret = SecretBytes.from_bytes(SECRET)
    assert JWK.OCT.dump(secret) == JWK.OCT.dump(SECRET)
    assert JWK.OCT.thumbprint(secret) == JWK.OCT.thumbprint(SECRET)
    loaded = JWK.OCT.load_secret(JWK.OCT.dump(secret))
    assert JWS.HS256.sign(b"{}", loaded) == JWS.HS256.sign(b"{}", SECRET)
    with pytest.raises(ValueError):
        JWK.RSA.load_secret(JWK.OCT.dump(secret))


def test_jwt_claims():
    claims = {
        "iss": "me",
        "sub": "you",
        "aud": ["a", "b"],
        "exp": 2000,
        "nbf": 1000,
        "iat": 1000,
        "sequence": 2**96 + 13,
    }
    token = jwt.encode(claims, SECRET, algorithm=JWS.HS256)
    assert unverified_header(token) == {"alg": "HS256", "typ": "JWT"}
    options = {"algorithm": JWS.HS256, "audience": "a", "now": 1500}
    assert jwt.decode(token, SECRET, issuer="me", subject="you", **options) == claims
    for overrides, message in [
        ({"now": 2000}, "expired"),
        ({"now": 999}, "not yet valid"),
        ({"now": float("nan")}, "finite"),
        ({"audience": "c"}, "aud"),
        ({"audience": None}, "aud"),
        ({"required": ["jti"]}, "jti"),
        ({"leeway": -1}, "leeway"),
    ]:
        with pytest.raises(ValueError, match=message):
            jwt.decode(token, SECRET, **{**options, **overrides})
    assert (
        jwt.decode(token, SECRET, **{**options, "now": 2005, "leeway": 10})["sub"]
        == "you"
    )
    with pytest.raises(ValueError, match="issuer|iss"):
        jwt.decode(token, SECRET, issuer="other", **options)
    with pytest.raises(InvalidTag):
        jwt.decode(token, SECRET, algorithm=JWS.HS384, audience="a", now=1500)


def test_jwt_encode_requires_json_numbers_and_encoded_payload():
    with pytest.raises(ValueError):
        jwt.encode({"custom": float("nan")}, SECRET, algorithm=JWS.HS256)
    with pytest.raises(ValueError, match="base64url"):
        jwt.encode({}, SECRET, algorithm=JWS.HS256, header={"b64": False})


def test_selectors_are_frozen():
    assert JWS.HS256 == JWS.HS256 and JWS.HS256.name == "HS256"
    assert JWE.ECDH_ES_A128KW.name == "ECDH-ES+A128KW"
    with pytest.raises(AttributeError):
        JWS.HS256.x = 1

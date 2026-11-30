"""OPAQUE-3DH tests.

Known answers come from RFC 9807 Appendix C.1 (real test vectors, KSF Identity),
taken from opaque-ke's ``src/tests/rfc9807_vectors.rs``.
"""

import copy
import json
import pickle
import unittest
from inspect import Parameter, signature
from pathlib import Path

from oxcrypto import InvalidTag
from oxcrypto.pake.opaque import OPAQUE, ClientLogin, ServerLogin, ServerSetup
from oxcrypto.password.argon2 import Parameters


def test_positional_only_inputs():
    for method, argument in (
        (OPAQUE.load_server_setup, "data"),
        (OPAQUE.start_registration, "password"),
        (OPAQUE.start_login, "password"),
        (OPAQUE.load_client_registration, "data"),
        (OPAQUE.load_client_login, "data"),
        (OPAQUE.load_server_login, "data"),
        (ServerLogin.finish, "ke3"),
    ):
        assert signature(method).parameters[argument].kind is Parameter.POSITIONAL_ONLY


VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[1] / "data" / "pake" / "opaque_rfc9807.json"
    ).read_text(encoding="utf-8")
)["vectors"]
SUITES = [
    OPAQUE.RISTRETTO255_SHA512,
    OPAQUE.X25519_SHA512,
    OPAQUE.P256_SHA256,
    OPAQUE.P384_SHA384,
    OPAQUE.P521_SHA512,
]
KSF = Parameters(memory_cost=64, time_cost=1, parallelism=1)
PASSWORD = b"correct horse"
CREDENTIAL = b"user-1"


def vector_fields(vector):
    fields = {
        k: bytes.fromhex(v) for k, v in vector.items() if k not in ("source", "suite")
    }
    ids = {
        "client_identity": fields.get("client_identity"),
        "server_identity": fields.get("server_identity"),
    }
    return fields, ids


def vector_setup(suite, fields):
    # opaque-ke layout: oprf_seed || server_private_key || dummy_public_key.
    return suite.load_server_setup(
        fields["oprf_seed"] + fields["server_private_key"] + fields["server_public_key"]
    )


def register(suite, setup, ksf=KSF, **ids):
    state, request = suite.start_registration(PASSWORD)
    response = setup.registration_response(request, credential_identifier=CREDENTIAL)
    return state.finish(PASSWORD, response, ksf=ksf, **ids)


def login(suite, setup, record, password=PASSWORD, ksf=KSF, **options):
    client, ke1 = suite.start_login(password)
    server, ke2 = setup.start_login(
        record, ke1, credential_identifier=CREDENTIAL, **options
    )
    ke3, session_key, export_key = client.finish(password, ke2, ksf=ksf, **options)
    return server, ke3, session_key, export_key


class OpaqueVectorTests(unittest.TestCase):
    def test_registration_response(self):
        for vector in VECTORS:
            with self.subTest(vector["source"]):
                fields, _ = vector_fields(vector)
                setup = vector_setup(getattr(OPAQUE, vector["suite"]), fields)
                self.assertEqual(setup.public_key(), fields["server_public_key"])
                response = setup.registration_response(
                    fields["registration_request"],
                    credential_identifier=fields["credential_identifier"],
                )
                self.assertEqual(response, fields["registration_response"])

    def test_login_against_vector_record(self):
        for vector in VECTORS:
            with self.subTest(vector["source"]):
                suite = getattr(OPAQUE, vector["suite"])
                fields, ids = vector_fields(vector)
                setup = vector_setup(suite, fields)
                client, ke1 = suite.start_login(fields["password"])
                server, ke2 = setup.start_login(
                    fields["registration_upload"],
                    ke1,
                    credential_identifier=fields["credential_identifier"],
                    context=fields["context"],
                    **ids,
                )
                ke3, session_key, export_key = client.finish(
                    fields["password"], ke2, ksf=None, context=fields["context"], **ids
                )
                self.assertEqual(export_key, fields["export_key"])
                self.assertEqual(server.finish(ke3), session_key)

    def test_server_login_state_vector(self):
        for vector in VECTORS:
            with self.subTest(vector["source"]):
                suite = getattr(OPAQUE, vector["suite"])
                fields, _ = vector_fields(vector)
                # opaque-ke layout: session_key || expected client MAC (KE3).
                state = fields["session_key"] + fields["ke3"]
                server = suite.load_server_login(state)
                self.assertEqual(server.to_bytes(), state)
                self.assertEqual(server.finish(fields["ke3"]), fields["session_key"])


class OpaqueProtocolTests(unittest.TestCase):
    def test_round_trip_every_suite(self):
        for suite in SUITES:
            for ksf in (KSF, None):
                with self.subTest(suite=suite, ksf=ksf):
                    setup = suite.generate()
                    self.assertIs(setup.algorithm, suite)
                    record, export_key = register(suite, setup, ksf=ksf)
                    server, ke3, session_key, login_export_key = login(
                        suite, setup, record, ksf=ksf
                    )
                    self.assertEqual(login_export_key, export_key)
                    self.assertEqual(server.finish(ke3), session_key)

    def test_identities_and_context_must_match(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        ids = {"client_identity": b"alice", "server_identity": b"bob"}
        record, _ = register(suite, setup, **ids)
        server, ke3, session_key, _ = login(suite, setup, record, context=b"app", **ids)
        self.assertEqual(server.finish(ke3), session_key)
        client, ke1 = suite.start_login(PASSWORD)
        _, ke2 = setup.start_login(
            record, ke1, credential_identifier=CREDENTIAL, context=b"app", **ids
        )
        with self.assertRaises(InvalidTag):
            client.finish(PASSWORD, ke2, ksf=KSF, context=b"other", **ids)
        with self.assertRaises(InvalidTag):
            login(suite, setup, record, context=b"app", client_identity=b"eve")

    def test_wrong_password_raises_invalid_tag(self):
        suite = OPAQUE.P256_SHA256
        setup = suite.generate()
        record, _ = register(suite, setup)
        with self.assertRaises(InvalidTag):
            login(suite, setup, record, password=b"wrong")

    def test_wrong_ksf_raises_invalid_tag(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        record, _ = register(suite, setup)
        with self.assertRaises(InvalidTag):
            login(suite, setup, record, ksf=None)

    def test_unknown_user_raises_invalid_tag(self):
        suite = OPAQUE.X25519_SHA512
        with self.assertRaises(InvalidTag):
            login(suite, suite.generate(), None)

    def test_tampered_ke3_raises_invalid_tag(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        record, _ = register(suite, setup)
        server, ke3, _, _ = login(suite, setup, record)
        with self.assertRaises(InvalidTag):
            server.finish(bytes([ke3[0] ^ 1]) + ke3[1:])

    def test_states_are_single_use(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        state, request = suite.start_registration(PASSWORD)
        response = setup.registration_response(
            request, credential_identifier=CREDENTIAL
        )
        record, _ = state.finish(PASSWORD, response, ksf=KSF)
        with self.assertRaises(ValueError):
            state.finish(PASSWORD, response, ksf=KSF)
        with self.assertRaises(ValueError):
            state.to_bytes()

        client, ke1 = suite.start_login(PASSWORD)
        server, ke2 = setup.start_login(record, ke1, credential_identifier=CREDENTIAL)
        ke3, _, _ = client.finish(PASSWORD, ke2, ksf=KSF)
        with self.assertRaises(ValueError):
            client.finish(PASSWORD, ke2, ksf=KSF)
        server.finish(ke3)
        with self.assertRaises(ValueError):
            server.finish(ke3)
        with self.assertRaises(ValueError):
            server.to_bytes()

    def test_failed_finish_consumes_state(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        record, _ = register(suite, setup)
        client, ke1 = suite.start_login(PASSWORD)
        _, ke2 = setup.start_login(record, ke1, credential_identifier=CREDENTIAL)
        with self.assertRaises(InvalidTag):
            client.finish(b"wrong", ke2, ksf=KSF)
        with self.assertRaises(ValueError):
            client.finish(PASSWORD, ke2, ksf=KSF)

        client, ke1 = suite.start_login(PASSWORD)
        server, ke2 = setup.start_login(record, ke1, credential_identifier=CREDENTIAL)
        with self.assertRaises(ValueError):
            client.finish(PASSWORD, ke2[:-1], ksf=KSF)
        with self.assertRaises(ValueError):
            client.finish(PASSWORD, ke2, ksf=KSF)
        with self.assertRaises(ValueError):
            server.finish(b"")
        with self.assertRaises(ValueError):
            server.to_bytes()

        state, _ = suite.start_registration(PASSWORD)
        with self.assertRaises(TypeError):
            state.finish(PASSWORD, b"", ksf=object())
        with self.assertRaises(ValueError):
            state.to_bytes()

    def test_ksf_allocation_failure_raises_memory_error(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        state, request = suite.start_registration(PASSWORD)
        response = setup.registration_response(
            request, credential_identifier=CREDENTIAL
        )
        with self.assertRaises(MemoryError):
            state.finish(
                PASSWORD,
                response,
                ksf=Parameters(memory_cost=2**32 - 1, time_cost=1, parallelism=1),
            )

    def test_serialization_round_trips(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                setup = suite.load_server_setup(suite.generate().to_bytes())
                self.assertEqual(
                    suite.load_server_setup(setup.to_bytes()).to_bytes(),
                    setup.to_bytes(),
                )

                state, request = suite.start_registration(PASSWORD)
                state = suite.load_client_registration(state.to_bytes())
                response = setup.registration_response(
                    request, credential_identifier=CREDENTIAL
                )
                record, _ = state.finish(PASSWORD, response, ksf=None)

                client, ke1 = suite.start_login(PASSWORD)
                client = suite.load_client_login(client.to_bytes())
                server, ke2 = setup.start_login(
                    record, ke1, credential_identifier=CREDENTIAL
                )
                server = suite.load_server_login(server.to_bytes())
                ke3, session_key, _ = client.finish(PASSWORD, ke2, ksf=None)
                self.assertEqual(server.finish(ke3), session_key)

    def test_suite_mismatch_is_rejected(self):
        setup = OPAQUE.RISTRETTO255_SHA512.generate()
        _, request = OPAQUE.P256_SHA256.start_registration(PASSWORD)
        with self.assertRaises(ValueError):
            setup.registration_response(request, credential_identifier=CREDENTIAL)

    def test_trailing_bytes_are_rejected(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        client, request = suite.start_registration(PASSWORD)
        response = setup.registration_response(
            request, credential_identifier=CREDENTIAL
        )
        record, _ = client.finish(PASSWORD, response, ksf=KSF)
        client, ke1 = suite.start_login(PASSWORD)
        server, ke2 = setup.start_login(record, ke1, credential_identifier=CREDENTIAL)
        ke3, _, _ = suite.load_client_login(client.to_bytes()).finish(
            PASSWORD, ke2, ksf=KSF
        )
        calls = {
            "request": lambda b: setup.registration_response(
                b, credential_identifier=CREDENTIAL
            ),
            "response": lambda b: suite.start_registration(PASSWORD)[0].finish(
                PASSWORD, b, ksf=KSF
            ),
            "record": lambda b: setup.start_login(
                b, ke1, credential_identifier=CREDENTIAL
            ),
            "ke1": lambda b: setup.start_login(
                record, b, credential_identifier=CREDENTIAL
            ),
            "ke2": lambda b: suite.load_client_login(client.to_bytes()).finish(
                PASSWORD, b, ksf=KSF
            ),
            "ke3": lambda b: suite.load_server_login(server.to_bytes()).finish(b),
            "setup": suite.load_server_setup,
            "client_registration": suite.load_client_registration,
            "client_login": suite.load_client_login,
            "server_login": suite.load_server_login,
        }
        valid = {
            "request": request,
            "response": response,
            "record": record,
            "ke1": ke1,
            "ke2": ke2,
            "ke3": ke3,
            "setup": setup.to_bytes(),
            "client_registration": suite.start_registration(PASSWORD)[0].to_bytes(),
            "client_login": client.to_bytes(),
            "server_login": server.to_bytes(),
        }
        for name, call in calls.items():
            with self.subTest(name), self.assertRaises(ValueError):
                call(valid[name] + b"\x00")

    def test_invalid_inputs(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        loaders = [
            suite.load_server_setup,
            suite.load_client_registration,
            suite.load_client_login,
            suite.load_server_login,
        ]
        for load in loaders:
            with self.subTest(load=load), self.assertRaises(ValueError):
                load(b"\x00" * 3)
        with self.assertRaises(ValueError):
            setup.registration_response(b"\x00" * 32, credential_identifier=CREDENTIAL)
        _, ke1 = suite.start_login(PASSWORD)
        with self.assertRaises(ValueError):
            setup.start_login(b"short", ke1, credential_identifier=CREDENTIAL)
        with self.assertRaises(ValueError):
            setup.start_login(None, ke1[:-1], credential_identifier=CREDENTIAL)
        state, _ = suite.start_registration(PASSWORD)
        with self.assertRaises(ValueError):
            state.finish(PASSWORD, b"\x00", ksf=None)
        with self.assertRaises(ValueError):
            state.finish(PASSWORD, b"\x00" * 64, ksf=Parameters(memory_cost=1))

    def test_wrong_types(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        with self.assertRaises(TypeError):
            suite.start_registration("password")
        with self.assertRaises(TypeError):
            suite.start_login(bytearray(PASSWORD))
        with self.assertRaises(TypeError):
            suite.load_server_setup(setup.to_bytes().hex())
        _, request = suite.start_registration(PASSWORD)
        with self.assertRaises(TypeError):
            setup.registration_response(request, credential_identifier="user")
        with self.assertRaises(TypeError):
            setup.registration_response(request, CREDENTIAL)
        state, request = suite.start_registration(PASSWORD)
        response = setup.registration_response(
            request, credential_identifier=CREDENTIAL
        )
        with self.assertRaises(TypeError):
            state.finish(PASSWORD, response, ksf=64)
        with self.assertRaises(TypeError):
            state.finish(PASSWORD, response)

    def test_secrets_not_exposed(self):
        suite = OPAQUE.RISTRETTO255_SHA512
        setup = suite.generate()
        client, _ = suite.start_login(PASSWORD)
        self.assertEqual(repr(suite), "OPAQUE.RISTRETTO255_SHA512")
        self.assertEqual(repr(setup), "<ServerSetup OPAQUE.RISTRETTO255_SHA512>")
        self.assertNotIn(setup.to_bytes().hex(), repr(setup))
        for value in (setup, client):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    pickle.dumps(value)
                with self.assertRaises(TypeError):
                    copy.copy(value)
                with self.assertRaises(TypeError):
                    copy.deepcopy(value)

    def test_classes_are_not_constructible(self):
        for cls in (ServerSetup, ClientLogin):
            with self.subTest(cls=cls), self.assertRaises(TypeError):
                cls()

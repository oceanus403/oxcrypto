from typing import ClassVar, final

from oxcrypto.password.argon2 import Parameters

@final
class OPAQUE:
    RISTRETTO255_SHA512: ClassVar[OPAQUE]
    X25519_SHA512: ClassVar[OPAQUE]
    P256_SHA256: ClassVar[OPAQUE]
    P384_SHA384: ClassVar[OPAQUE]
    P521_SHA512: ClassVar[OPAQUE]

    def generate(self) -> ServerSetup: ...
    def load_server_setup(self, data: bytes, /) -> ServerSetup: ...
    def start_registration(
        self, password: bytes, /
    ) -> tuple[ClientRegistration, bytes]: ...
    def start_login(self, password: bytes, /) -> tuple[ClientLogin, bytes]: ...
    def load_client_registration(self, data: bytes, /) -> ClientRegistration: ...
    def load_client_login(self, data: bytes, /) -> ClientLogin: ...
    def load_server_login(self, data: bytes, /) -> ServerLogin: ...

@final
class ServerSetup:
    @property
    def suite(self) -> OPAQUE: ...
    def public_key(self) -> bytes: ...
    def to_bytes(self) -> bytes: ...
    def registration_response(
        self, request: bytes, /, *, credential_identifier: bytes
    ) -> bytes: ...
    def start_login(
        self,
        record: bytes | None,
        ke1: bytes,
        /,
        *,
        credential_identifier: bytes,
        context: bytes = b"",
        client_identity: bytes | None = None,
        server_identity: bytes | None = None,
    ) -> tuple[ServerLogin, bytes]: ...

@final
class ClientRegistration:
    def finish(
        self,
        password: bytes,
        response: bytes,
        /,
        *,
        ksf: Parameters | None,
        client_identity: bytes | None = None,
        server_identity: bytes | None = None,
    ) -> tuple[bytes, bytes]: ...
    def to_bytes(self) -> bytes: ...

@final
class ClientLogin:
    def finish(
        self,
        password: bytes,
        ke2: bytes,
        /,
        *,
        ksf: Parameters | None,
        context: bytes = b"",
        client_identity: bytes | None = None,
        server_identity: bytes | None = None,
    ) -> tuple[bytes, bytes, bytes]: ...
    def to_bytes(self) -> bytes: ...

@final
class ServerLogin:
    def finish(self, ke3: bytes, /) -> bytes: ...
    def to_bytes(self) -> bytes: ...

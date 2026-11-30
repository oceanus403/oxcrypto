from typing import ClassVar, Literal, Never, Self, final

@final
class PEM:
    RFC7468: ClassVar[PEM]

    def __new__(cls, _: Never, /) -> Self: ...
    def encode(
        self,
        data: bytes,
        /,
        *,
        label: str,
        line_ending: Literal["\n", "\r\n", "\r"] = "\n",
    ) -> bytes: ...
    def decode(self, data: bytes, /) -> tuple[str, bytes]: ...

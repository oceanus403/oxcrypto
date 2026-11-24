from typing import ClassVar, Literal, final

@final
class PEM:
    RFC7468: ClassVar[PEM]

    def encode(
        self,
        data: bytes,
        /,
        *,
        label: str,
        line_ending: Literal["\n", "\r\n", "\r"] = "\n",
    ) -> bytes: ...
    def decode(self, data: bytes, /) -> tuple[str, bytes]: ...

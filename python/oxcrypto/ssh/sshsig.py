"""SSH signatures (OpenSSH PROTOCOL.sshsig)."""

from .._native import ssh as _ssh

SSHSIG = _ssh.SSHSIG

__all__ = ["SSHSIG"]

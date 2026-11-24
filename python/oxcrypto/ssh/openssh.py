"""OpenSSH key, authorized_keys, known_hosts and certificate formats."""

from .._native import ssh as _ssh

OPENSSH = _ssh.OPENSSH
AuthorizedKey = _ssh.AuthorizedKey
KnownHost = _ssh.KnownHost
Certificate = _ssh.Certificate

__all__ = ["OPENSSH", "AuthorizedKey", "Certificate", "KnownHost"]

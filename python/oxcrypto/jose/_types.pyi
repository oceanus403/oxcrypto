from oxcrypto import SecretBytes

from ..signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from ..signature.ed448 import Ed448PrivateKey, Ed448PublicKey
from ..signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ..signature.ml_dsa import MLDSAPrivateKey, MLDSAPublicKey
from ..signature.rsa import RSAPrivateKey, RSAPublicKey

type SigningKey = (
    bytes
    | SecretBytes
    | RSAPrivateKey
    | ECDSAPrivateKey
    | Ed25519PrivateKey
    | Ed448PrivateKey
    | MLDSAPrivateKey
)
type VerifyingKey = (
    bytes
    | SecretBytes
    | RSAPublicKey
    | ECDSAPublicKey
    | Ed25519PublicKey
    | Ed448PublicKey
    | MLDSAPublicKey
)

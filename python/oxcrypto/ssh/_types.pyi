from ..signature.dsa import DSAPrivateKey, DSAPublicKey
from ..signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from ..signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ..signature.rsa import RSAPrivateKey, RSAPublicKey

type PrivateKey = Ed25519PrivateKey | ECDSAPrivateKey | RSAPrivateKey | DSAPrivateKey
type PublicKey = Ed25519PublicKey | ECDSAPublicKey | RSAPublicKey | DSAPublicKey

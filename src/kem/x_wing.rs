use x_wing::DecapsulationKeyRejectNonContrib;

use super::template::{Seeded, kem};

kem! {
    /// X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem).
    /// Private keys serialize as the 32-byte seed. Decapsulation rejects
    /// non-contributory X25519 shares.
    XWing, "X_WING", XWingPrivateKey, "XWingPrivateKey", XWingPublicKey, "XWingPublicKey",
    "oxcrypto.kem.x_wing" {
        XWing = "X_WING" => &Seeded::<DecapsulationKeyRejectNonContrib>::BACKEND,
    }
}

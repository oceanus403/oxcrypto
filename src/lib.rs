use pyo3::prelude::*;

mod aead;
mod age;
mod cipher;
mod encoding;
mod encryption;
mod errors;
mod exchange;
mod hash;
mod hazmat;
mod hd;
mod hpke;
mod int;
mod kdf;
mod kem;
mod keywrap;
mod mac;
mod nacl;
mod oprf;
mod otp;
mod pake;
mod password;
mod pki;
mod random;
mod secret_sharing;
mod signature;
mod ssh;
mod stream;
mod threshold;
mod universal_hash;
mod vrf;
mod xof;

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    aead::register(module)?;
    age::register(module)?;
    cipher::register(module)?;
    encoding::register(module)?;
    encryption::register(module)?;
    errors::register(module)?;
    exchange::register(module)?;
    hash::register(module)?;
    hazmat::register(module)?;
    hd::register(module)?;
    hpke::register(module)?;
    kdf::register(module)?;
    kem::register(module)?;
    keywrap::register(module)?;
    mac::register(module)?;
    nacl::register(module)?;
    otp::register(module)?;
    pake::register(module)?;
    pki::register(module)?;
    oprf::register(module)?;
    password::register(module)?;
    random::register(module)?;
    secret_sharing::register(module)?;
    signature::register(module)?;
    ssh::register(module)?;
    stream::register(module)?;
    threshold::register(module)?;
    universal_hash::register(module)?;
    vrf::register(module)?;
    xof::register(module)
}

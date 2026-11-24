use pyo3::prelude::*;
use pyo3::types::PyModule;

mod ascon_hash256;
mod belt_hash;
mod blake2;
mod blake3;
mod fsb;
mod gost94;
mod groestl;
mod jh;
mod keccak;
mod kupyna;
mod md2;
mod md4;
mod md5;
mod ripemd;
mod sha1;
mod sha1_checked;
mod sha2;
mod sha3;
mod shabal;
mod skein;
mod sm3;
mod streebog;
mod template;
mod tiger;
mod whirlpool;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let hash = PyModule::new(module.py(), "hash")?;
    hash.add_class::<ascon_hash256::AsconHash256Family>()?;
    hash.add_class::<belt_hash::BeltHashFamily>()?;
    hash.add_class::<blake2::Blake2>()?;
    hash.add_class::<blake3::Blake3>()?;
    hash.add_class::<fsb::Fsb>()?;
    hash.add_class::<gost94::Gost94Family>()?;
    hash.add_class::<groestl::Groestl>()?;
    hash.add_class::<jh::Jh>()?;
    hash.add_class::<keccak::Keccak>()?;
    hash.add_class::<kupyna::Kupyna>()?;
    hash.add_class::<md2::Md2>()?;
    hash.add_class::<md4::Md4>()?;
    hash.add_class::<md5::Md5>()?;
    hash.add_class::<ripemd::Ripemd>()?;
    hash.add_class::<sha1::Sha1>()?;
    hash.add_class::<sha1_checked::Sha1Checked>()?;
    hash.add_class::<template::CollisionResult>()?;
    hash.add_class::<sha2::Sha2>()?;
    hash.add_class::<sha3::Sha3>()?;
    hash.add_class::<shabal::Shabal>()?;
    hash.add_class::<skein::Skein>()?;
    hash.add_class::<sm3::Sm3>()?;
    hash.add_class::<streebog::Streebog>()?;
    hash.add_class::<tiger::TigerFamily>()?;
    hash.add_class::<whirlpool::Whirlpool>()?;
    module.add_submodule(&hash)
}

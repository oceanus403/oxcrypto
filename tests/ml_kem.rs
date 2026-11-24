//! NIST ACVP vectors for the RustCrypto `ml-kem` crate behind `oxcrypto.kem.ml_kem`, and
//! differential tests against `libcrux-ml-kem` (development-only dependency).
#![allow(deprecated)] // FIPS 203 expanded decapsulation keys are deprecated upstream in favor of seeds.

use ml_kem::array::Array;
use ml_kem::{
    Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem512,
    MlKem768, MlKem1024, TryKeyInit,
};

const ACVP: &str = include_str!("data/kem/ml_kem_acvp.txt");

fn hex(text: &str) -> Vec<u8> {
    base16ct::lower::decode_vec(text).expect("hex vector field")
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("OS randomness");
    bytes
}

macro_rules! ml_kem_tests {
    ($acvp:ident, $differential:ident, $size:literal, $params:ty, $libcrux:ident) => {
        #[test]
        fn $acvp() {
            let mut count = 0;
            for line in ACVP.lines().filter(|line| !line.starts_with('#')) {
                let fields: Vec<&str> = line.split(' ').collect();
                if fields[1] != $size {
                    continue;
                }
                count += 1;
                match fields[0] {
                    "keygen" => {
                        let seed = [hex(fields[2]), hex(fields[3])].concat();
                        let dk = DecapsulationKey::<$params>::from_seed(
                            Array::try_from(seed.as_slice()).unwrap(),
                        );
                        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), hex(fields[4]));
                        assert_eq!(dk.to_expanded_bytes().as_slice(), hex(fields[5]));
                    }
                    "encap" => {
                        let ek =
                            EncapsulationKey::<$params>::new_from_slice(&hex(fields[2])).unwrap();
                        let m = Array::try_from(hex(fields[3]).as_slice()).unwrap();
                        let (ct, k) = ek.encapsulate_deterministic(&m);
                        assert_eq!(ct.as_slice(), hex(fields[4]));
                        assert_eq!(k.as_slice(), hex(fields[5]));
                    }
                    "decap" => {
                        let dk = DecapsulationKey::<$params>::from_expanded_bytes(
                            &Array::try_from(hex(fields[2]).as_slice()).unwrap(),
                        )
                        .unwrap();
                        let ct = Array::try_from(hex(fields[3]).as_slice()).unwrap();
                        assert_eq!(dk.decapsulate(&ct).as_slice(), hex(fields[4]));
                    }
                    "dkcheck" => {
                        let dk = hex(fields[2]);
                        let valid = DecapsulationKey::<$params>::from_expanded_bytes(
                            &Array::try_from(dk.as_slice()).unwrap(),
                        )
                        .is_ok();
                        assert_eq!(valid, fields[3] == "1");
                    }
                    kind => panic!("unknown ACVP record {kind}"),
                }
            }
            assert!(count > 0);
        }

        #[test]
        fn $differential() {
            use libcrux_ml_kem::$libcrux;
            for _ in 0..32 {
                let seed: [u8; 64] = random();
                let dk = DecapsulationKey::<$params>::from_seed(seed.into());
                let ek = dk.encapsulation_key();
                let pair = $libcrux::generate_key_pair(seed);
                assert_eq!(ek.to_bytes().as_slice(), pair.pk());
                assert_eq!(dk.to_expanded_bytes().as_slice(), pair.sk());

                let m: [u8; 32] = random();
                let (ct, k) = ek.encapsulate_deterministic(&m.into());
                let (libcrux_ct, libcrux_k) = $libcrux::encapsulate(pair.public_key(), m);
                assert_eq!(ct.as_slice(), libcrux_ct.as_slice());
                assert_eq!(k.as_slice(), libcrux_k.as_slice());
                assert_eq!(dk.decapsulate(&ct), k);

                // Implicit rejection must agree on a corrupted ciphertext.
                let mut corrupted = ct.clone();
                corrupted[0] ^= 1;
                let libcrux_corrupted = corrupted.0.into();
                assert_eq!(
                    dk.decapsulate(&corrupted).as_slice(),
                    $libcrux::decapsulate(pair.private_key(), &libcrux_corrupted).as_slice()
                );
            }
        }
    };
}

ml_kem_tests!(acvp_512, libcrux_512, "512", MlKem512, mlkem512);
ml_kem_tests!(acvp_768, libcrux_768, "768", MlKem768, mlkem768);
ml_kem_tests!(acvp_1024, libcrux_1024, "1024", MlKem1024, mlkem1024);

//! Local client settings lock. This does not replace daemon IPC authentication.
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn hash_pin(pin: &str) -> String {
    let mut salt = [0; 16];
    OsRng.fill_bytes(&mut salt);
    let digest = Sha256::new()
        .chain_update(salt)
        .chain_update(pin.as_bytes())
        .finalize();
    format!("sha256${}${}", hex::encode(salt), hex::encode(digest))
}

pub fn verify_pin(pin: &str, stored: &str) -> bool {
    let Some((salt, hash)) = stored
        .strip_prefix("sha256$")
        .and_then(|s| s.split_once('$'))
    else {
        return false;
    };
    let (mut raw, mut expected) = ([0; 16], [0; 32]);
    if pin.is_empty()
        || hex::decode_to_slice(salt, &mut raw).is_err()
        || hex::decode_to_slice(hash, &mut expected).is_err()
    {
        return false;
    }
    let actual = Sha256::new()
        .chain_update(raw)
        .chain_update(pin.as_bytes())
        .finalize();
    bool::from(expected.ct_eq(&actual[..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn random_salt_and_strict_verification() {
        let a = hash_pin("003991");
        assert_ne!(a, hash_pin("003991"));
        assert!(verify_pin("003991", &a));
        assert!(!verify_pin("3991", &a));
        assert!(!verify_pin("003991", &a[..a.len() - 1]));
        assert!(!verify_pin("003991", "sha256$?$?"));
        assert!(!verify_pin("", &hash_pin("")));
    }
}

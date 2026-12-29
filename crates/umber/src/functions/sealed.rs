//! Secrets that dotenvx has sealed, by ECIES on secp256k1 with HKDF-SHA256 and AES-256-GCM.

use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::Mac;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{PublicKey, SecretKey};

use crate::storage::s3::signature::{from_hex, mac};

pub const SEALED: &str = "encrypted:";

/// What is within, if one of the keys opens it. `keys` has them as `DOTENV_PRIVATE_KEY` does, with commas between.
pub fn opened(sealed: &str, keys: &str) -> Option<String> {
    let message = STANDARD.decode(sealed).ok()?;
    let (public, rest) = message.split_at_checked(65)?;
    let (nonce, rest) = rest.split_at_checked(16)?;
    let (tag, contents) = rest.split_at_checked(16)?;
    let nonce = Nonce::<U16>::try_from(nonce).ok()?;
    let contents = [contents, tag].concat();
    let once = PublicKey::from_sec1_bytes(public).ok()?;
    let open = |key: &str| {
        let key = SecretKey::from_slice(&from_hex(key.trim())?).ok()?;
        let point = once.to_projective() * *key.to_nonzero_scalar();
        let shared = PublicKey::try_from(point).ok()?.to_sec1_point(false);
        let key = derived(&[public, shared.as_bytes()].concat());
        let cipher = AesGcm::<Aes256, U16>::new_from_slice(&key).ok()?;
        String::from_utf8(cipher.decrypt(&nonce, &*contents).ok()?).ok()
    };
    keys.split(',').find_map(open)
}

/// HKDF without salt or context, for as many bytes as one round gives.
fn derived(secret: &[u8]) -> Vec<u8> {
    let extracted = mac(&[0; 32], secret).finalize().into_bytes();
    mac(&extracted, &[1]).finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::opened;

    #[test]
    fn opens_what_dotenvx_sealed() {
        let sealed = "BFqoCxMsURrla/Gy8kpzlbbAOwQJvL8MmoElTRlAnH6KTAiZvUOhcW8ktp/hJU6dFq2YW9a+rPBb3bVIR6Wj+HBGNDQWPmuMfNHK6xQEHpRgO8sOhuh6LFMblcyZlS4F22+DfxJuddeGyIR82g==";
        let key = "a6c3d6a55c4e270fd18e4513950ae45377312822f77f02291745f37e7c6a8e1a";
        assert_eq!(opened(sealed, key).as_deref(), Some("hello wörld"));
        let several = format!("none,{}, {key}", key.replace('a', "b"));
        assert_eq!(opened(sealed, &several).as_deref(), Some("hello wörld"));
        assert_eq!(opened(sealed, &key.replace('a', "b")), None);
        assert_eq!(opened("AAAA", key), None);
        assert_eq!(opened(&sealed.replace("g==", "w=="), key), None);
    }
}

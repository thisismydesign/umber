//! Codes from an authenticator app, RFC 6238, with the settings every such app assumes.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use qrcodegen::{QrCode, QrCodeEcc};
use rand::RngExt;
use ring::hmac;

/// Seconds a code is shown.
const PERIOD: i64 = 30;
const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const PLAIN: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

/// 160 random bits, as the letters people type.
pub fn new_secret() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    bytes.iter().map(|byte| LETTERS[usize::from(byte % 32)] as char).collect()
}

/// The bytes behind the letters.
fn key(secret: &str) -> Vec<u8> {
    let (mut key, mut bits, mut count) = (vec![], 0_u32, 0);
    let values = secret.bytes().filter_map(|c| LETTERS.iter().position(|letter| *letter == c));
    for value in values {
        bits = bits << 5 | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            key.push((bits >> count) as u8);
        }
    }
    key
}

fn code(secret: &str, period: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key(secret));
    let digest = hmac::sign(&key, &period.to_be_bytes());
    let digest = digest.as_ref();
    let start = usize::from(digest[digest.len() - 1] & 15);
    let number =
        digest[start..start + 4].iter().fold(0, |number, byte| number << 8 | u32::from(*byte));
    format!("{:06}", (number & 0x7fff_ffff) % 1_000_000)
}

/// The period, counted since 1970, that `given` is the code of; clocks may differ by one.
pub fn period(secret: &str, given: &str, now: i64) -> Option<i64> {
    let current = now / PERIOD;
    (current - 1..=current + 1).find(|period| code(secret, *period) == given.trim())
}

/// What an app reads from the picture.
pub fn address(issuer: &str, account: &str, secret: &str) -> String {
    let issuer = utf8_percent_encode(issuer, PLAIN);
    let account = utf8_percent_encode(account, PLAIN);
    format!(
        "otpauth://totp/{issuer}:{account}?algorithm=SHA1&digits=6&issuer={issuer}&period={PERIOD}&secret={secret}"
    )
}

/// The address as a picture; none if it is too long for one. No `#` in it, since clients put it in a data URL as it is.
pub fn picture(address: &str) -> Option<String> {
    const MARGIN: i32 = 4;
    // More correction makes a finer picture, which on a screen is harder to scan.
    let code = QrCode::encode_text(address, QrCodeEcc::Medium).ok()?;
    let side = code.size() + 2 * MARGIN;
    let modules = (0..code.size()).flat_map(|y| (0..code.size()).map(move |x| (x, y)));
    let dark: String = modules
        .filter(|(x, y)| code.get_module(*x, *y))
        .map(|(x, y)| format!("M{} {}h1v1h-1z", x + MARGIN, y + MARGIN))
        .collect();
    Some(format!(
        "<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{size}\" height=\"{size}\" \
         viewBox=\"0 0 {side} {side}\" shape-rendering=\"crispEdges\"><path fill=\"white\" d=\"M0 0h{side}v{side}H0z\"/>\
         <path d=\"{dark}\"/></svg>\n",
        size = side * 4,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `12345678901234567890`, as RFC 6238 has it in appendix B.
    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn makes_the_codes_of_the_standard() {
        assert_eq!(period(SECRET, " 287082 ", 59), Some(1));
        for (at, expected) in [(1_111_111_109, "081804"), (20_000_000_000, "353130")] {
            assert_eq!(period(SECRET, expected, at), Some(at / PERIOD));
            for (off, found) in [(-60, false), (-30, true), (30, true), (60, false)] {
                assert_eq!(period(SECRET, expected, at + off).is_some(), found, "{at} {off}");
            }
        }
        assert_eq!(period(SECRET, "", 59), None);
    }

    #[test]
    fn makes_secrets_apps_can_read() {
        let (one, other) = (new_secret(), new_secret());
        assert_ne!(one, other);
        assert_eq!((one.len(), key(&one).len()), (32, 20));
    }

    #[test]
    fn draws_an_address() {
        let address = address("My: App", "ada+1@x.test", "ABC");
        assert!(address.starts_with("otpauth://totp/My%3A%20App:ada%2B1%40x.test?algorithm=SHA1"));
        let picture = picture(&address).unwrap();
        // The three corners an app looks for.
        assert!(picture.contains("M4 4h1v1h-1z") && !picture.contains('#'));
        assert_eq!(super::picture(&"x".repeat(3000)), None);
    }
}

//! Hashes that others made of a password: Argon2, and Firebase's scrypt. GoTrue reads the same ones.

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::RngExt;

/// What GoTrue gives a hash of Argon2 to work in at most, in KiB; scrypt gets no more here.
const MOST_MEMORY: u64 = 1024 * 1024;

pub enum Hash<'a> {
    Bcrypt(&'a str),
    Argon2 {
        hasher: Box<Argon2<'static>>,
        salt: Vec<u8>,
        digest: Vec<u8>,
        /// In KiB.
        memory: u64,
    },
    Firebase {
        params: scrypt::Params,
        salt: Vec<u8>,
        /// The project's, which is sealed with what comes of the password.
        key: Vec<u8>,
        digest: Vec<u8>,
        memory: u64,
    },
}

/// The settings of `name=value,…`, if they are these, in this order.
fn settings<const N: usize>(text: &str, names: [&str; N]) -> Option<[u64; N]> {
    let mut values = [0; N];
    let mut given = text.split(',');
    for (value, name) in values.iter_mut().zip(names) {
        *value = given.next()?.strip_prefix(name)?.strip_prefix('=')?.parse().ok()?;
    }
    given.next().is_none().then_some(values)
}

impl<'a> Hash<'a> {
    pub fn read(text: &'a str) -> Result<Self, &'static str> {
        if text.starts_with("$argon2") {
            return Self::argon2(text)
                .ok_or("want $argon2id or $argon2i, v=19, up to 1 GiB, 20 rounds and 16 lanes");
        }
        if text.starts_with("$fbscrypt") {
            return Self::firebase(text).ok_or(
                "want $fbscrypt$v=1,n=…,r=…,p=…,ss=<salt separator>,sk=<signer key>$<salt>$<hash>, up to 1 GiB",
            );
        }
        // It says so itself when it cannot be read, but only once there is a password.
        let cost = text.strip_prefix("$2").and_then(|rest| rest.get(2..4)?.parse::<u32>().ok());
        let whole = text.len() == 60 && cost.is_some_and(|cost| (4..=31).contains(&cost));
        whole
            .then_some(Self::Bcrypt(text))
            .ok_or("want a hash of bcrypt, Argon2 or Firebase's scrypt")
    }

    fn argon2(text: &str) -> Option<Self> {
        let [_, algorithm, "v=19", costs, salt, digest] = text.split('$').collect::<Vec<_>>()[..]
        else {
            return None;
        };
        let algorithm = match algorithm {
            "argon2id" => Algorithm::Argon2id,
            "argon2i" => Algorithm::Argon2i,
            _ => return None,
        };
        let [memory, rounds, lanes] = settings(costs, ["m", "t", "p"])?;
        if memory > MOST_MEMORY || rounds > 20 || lanes > 16 {
            return None;
        }
        let (salt, digest) =
            (STANDARD_NO_PAD.decode(salt).ok()?, STANDARD_NO_PAD.decode(digest).ok()?);
        if salt.len() < argon2::MIN_SALT_LEN {
            return None;
        }
        let params = Params::new(memory as u32, rounds as u32, lanes as u32, Some(digest.len()));
        let hasher = Box::new(Argon2::new(algorithm, Version::V0x13, params.ok()?));
        Some(Self::Argon2 { hasher, salt, digest, memory })
    }

    fn firebase(text: &str) -> Option<Self> {
        let [_, "fbscrypt", costs, salt, digest] = text.split('$').collect::<Vec<_>>()[..] else {
            return None;
        };
        let (costs, key) = costs.split_once(",sk=")?;
        let (costs, separator) = costs.split_once(",ss=").unwrap_or((costs, ""));
        let [1, exponent, size, lanes] = settings(costs, ["v", "n", "r", "p"])? else {
            return None;
        };
        let memory = 1_u64.checked_shl(exponent.try_into().ok()?)?.checked_mul(size)? / 8;
        if exponent == 0 || memory > MOST_MEMORY || lanes > 16 {
            return None;
        }
        let params = scrypt::Params::new(exponent as u8, size as u32, lanes as u32).ok()?;
        let read = |text: &str| STANDARD.decode(text).ok();
        let salt = [read(salt)?, read(separator)?].concat();
        Some(Self::Firebase { params, salt, key: read(key)?, digest: read(digest)?, memory })
    }

    /// Whether checking it takes so much memory that several at once might be too many.
    pub fn is_large(&self) -> bool {
        match self {
            Self::Bcrypt(_) => false,
            Self::Argon2 { memory, .. } | Self::Firebase { memory, .. } => *memory > 64 * 1024,
        }
    }

    pub fn matches(&self, password: &str) -> bool {
        let password = password.as_bytes();
        match self {
            Self::Bcrypt(hash) => bcrypt::verify(password, hash).unwrap_or(false),
            Self::Argon2 { hasher, salt, digest, .. } => {
                let mut own = vec![0; digest.len()];
                hasher.hash_password_into(password, salt, &mut own).is_ok() && same(&own, digest)
            }
            Self::Firebase { params, salt, key, digest, .. } => {
                let mut opener = [0; 32];
                let made = scrypt::scrypt(password, salt, params, &mut opener);
                let mut own = key.clone();
                ctr::Ctr128BE::<Aes256>::new(&opener.into(), &[0; 16].into())
                    .apply_keystream(&mut own);
                made.is_ok() && !own.is_empty() && same(&own, digest)
            }
        }
    }
}

/// In a time that does not tell how much is right.
fn same(one: &[u8], other: &[u8]) -> bool {
    let differs = one.iter().zip(other).fold(0, |differs, (a, b)| differs | (a ^ b));
    one.len() == other.len() && differs == 0
}

/// In the form GoTrue reads, though it makes them a hundred times dearer: a recovery code holds 65 random bits or more,
/// which no hash needs to protect, and ten at a time would hold up everybody's sign-in.
pub fn of_code(code: &str) -> String {
    let (memory, rounds, lanes) = (256, 1, 1);
    let params = Params::new(memory, rounds, lanes, Some(32)).expect("they are in range");
    let (salt, mut digest): ([u8; 16], _) = (rand::rng().random(), [0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(code.as_bytes(), &salt, &mut digest)
        .expect("there is memory for it");
    let [salt, digest] = [&salt[..], &digest].map(|part| STANDARD_NO_PAD.encode(part));
    format!("$argon2id$v=19$m={memory},t={rounds},p={lanes}${salt}${digest}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The first four are from GoTrue's own tests.
    const FIREBASE: &str = "$fbscrypt$v=1,n=14,r=8,p=1,ss=Bw==,sk=ou9tdYTGyYm8kuR6Dt0Bp0kDuAYoXrK16mbZO4yGwAn3oLspjnN0/c41v8xZnO1n14J3MjKj1b2g6AUCAlFwMw==$C0sHCg9ek77hsg==$zKVTMvnWVw5BBOZNUdnsalx4c4c7y/w7IS5p6Ut2+CfEFFlz37J9huyQfov4iizN8dbjvEJlM5tQaJP84+hfTw==";
    const ARGON2ID: &str = "$argon2id$v=19$m=32,t=3,p=2$SFVpOWJ0eXhjRzVkdGN1RQ$RXnb8rh7LaDcn07xsssqqulZYXOM/EUCEFMVcAcyYVk";
    const ARGON2I: &str =
        "$argon2i$v=19$m=16,t=2,p=1$bGJRWThNOHJJTVBSdHl2dQ$NfEnUOuUpb7F2fQkgFUG4g";
    const BCRYPT: &str = "$2y$04$mIJxfrCaEI3GukZe11CiXublhEFanu5.ododkll1WphfSp6pn4zIu";

    #[test]
    fn knows_the_password_behind_each() {
        let code = of_code("abcd");
        for (hash, password) in [
            (FIREBASE, "mytestpassword"),
            (ARGON2ID, "test"),
            (ARGON2I, "test"),
            (BCRYPT, "test"),
            (&code, "abcd"),
        ] {
            let read = Hash::read(hash).unwrap();
            assert!(read.matches(password) && !read.matches("test1"), "{hash}");
            assert!(!read.is_large());
        }
        let large = ARGON2ID.replace("m=32", "m=65537");
        assert!(Hash::read(&large).unwrap().is_large());
    }

    #[test]
    fn refuses_what_it_cannot_check_or_what_would_cost_too_much() {
        for (hash, from, to) in [
            (ARGON2ID, "$argon2id", "$argon2d"),
            (ARGON2ID, "v=19", "v=16"),
            (ARGON2ID, "p=2", "p=2,data=abc"),
            (ARGON2ID, "p=2", "p=17"),
            (ARGON2ID, "p=2", "p=x"),
            (ARGON2ID, ",p=2", ""),
            (ARGON2ID, "m=32", "m=1048577"),
            (ARGON2ID, "m=32", "m=1"),
            (ARGON2ID, "t=3", "t=21"),
            (ARGON2ID, "$SFVpOWJ0eXhjRzVkdGN1RQ", "$!!!"),
            (ARGON2ID, "$SFVpOWJ0eXhjRzVkdGN1RQ", "$"),
            (ARGON2ID, "$RXnb8rh7LaDcn07xsssqqulZYXOM/EUCEFMVcAcyYVk", "$"),
            (ARGON2ID, "$RXnb8rh7LaDcn07xsssqqulZYXOM/EUCEFMVcAcyYVk", ""),
            (FIREBASE, "v=1", "v=2"),
            (FIREBASE, "n=14", "n=0"),
            (FIREBASE, "n=14", "n=21"),
            (FIREBASE, "n=14", "n=4294967297"),
            (FIREBASE, "r=8", "r=0"),
            (FIREBASE, "r=8", "r=18446744073709551615"),
            (FIREBASE, "p=1", "p=0"),
            (FIREBASE, "p=1", "p=17"),
            (FIREBASE, "ss=Bw==", "ss=!!!"),
            (FIREBASE, "sk=ou9", "sk=!!!"),
            (FIREBASE, "$C0sHCg9ek77hsg==", "$!!!"),
            (FIREBASE, "$C0sHCg9ek77hsg==", ""),
            (BCRYPT, "$04$", "$99$"),
            (BCRYPT, "$2y", "$1y"),
            (BCRYPT, "zIu", ""),
        ] {
            let changed = hash.replacen(from, to, 1);
            assert!(changed != hash && Hash::read(&changed).is_err(), "{changed}");
        }
        assert!(Hash::read("$2é").is_err());
    }
}

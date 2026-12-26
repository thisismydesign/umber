use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{TimeDelta, Utc};
use ferrumbase::{Chain, Config};
use ferrumbase_testing::{Answer, App, PUBLISHABLE_KEY};
use k256::ecdsa::SigningKey;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};

const SITE: &str = "https://app.example";

pub struct Wallet(SigningKey);

impl Wallet {
    pub fn new() -> Self {
        Self(SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap())
    }

    /// At the web app that tests have by default.
    pub async fn enter(&self, app: &App) -> Answer {
        let site = "http://localhost:3000/";
        let text = message("Ethereum", &self.address(), "localhost:3000", site, "");
        enter(app, "ethereum", &text, &self.sign(&text)).await
    }

    fn address(&self) -> String {
        let point = self.0.verifying_key().to_sec1_point(false);
        let digest = Keccak256::digest(&point.as_bytes()[1..]);
        let digits: String = digest[12..].iter().map(|byte| format!("{byte:02x}")).collect();
        format!("0x{digits}")
    }

    fn sign(&self, text: &str) -> String {
        let prefixed = format!("\u{19}Ethereum Signed Message:\n{}{text}", text.len());
        let digest = Keccak256::digest(prefixed);
        let (signature, recovery) = self.0.sign_prehash_recoverable(&digest);
        let bytes = [&signature.to_bytes()[..], &[recovery.to_byte()]].concat();
        bytes.iter().map(|byte| format!("{byte:02X}")).collect()
    }
}

fn message(chain: &str, address: &str, domain: &str, uri: &str, more: &str) -> String {
    let issued = Utc::now().to_rfc3339();
    format!(
        "{domain} wants you to sign in with your {chain} account:\n{address}\n\nURI: {uri}\nVersion: 1\nIssued At: {issued}{more}"
    )
}

async fn enter(app: &App, chain: &str, message: &str, signature: &str) -> Answer {
    let body = json!({ "chain": chain, "message": message, "signature": signature });
    let call = app.call("POST", "/auth/v1/token?grant_type=web3").key(PUBLISHABLE_KEY);
    call.json(body).send().await
}

fn on(config: &mut Config) {
    config.enable_signup = true;
    config.site_url = SITE.into();
    config.redirect_urls = vec!["http://localhost:3000/*".into()];
    config.wallets = vec![Chain::Ethereum, Chain::Solana];
}

fn said(answer: &Answer) -> (u16, String) {
    let body = answer.json();
    let text = [&body["error_description"], &body["msg"]].into_iter().find_map(Value::as_str);
    (answer.status.as_u16(), text.unwrap_or_default().to_owned())
}

#[tokio::test]
async fn takes_a_message_once() {
    let app = App::with(on, |app| app).await;
    let wallet = Wallet::new();
    let address = wallet.address();
    let text = message("Ethereum", &address, "app.example", SITE, "\nChain ID: 1");
    let signature = wallet.sign(&text);
    let prefixed = format!("0x{signature}");
    let both = tokio::join!(
        enter(&app, "ethereum", &text, &signature),
        enter(&app, "ethereum", &text, &prefixed)
    );
    let mut both = [said(&both.0), said(&both.1)];
    both.sort();
    let used = (400, "Signed message has been used already".to_owned());
    assert_eq!(both, [(200, String::new()), used.clone()]);
    // The same signature written another way is the same message.
    let (r_and_s, v) = signature.split_at(128);
    let v = u8::from_str_radix(v, 16).unwrap() + 27;
    let again = enter(&app, "ethereum", &text, &format!("0x{r_and_s}{v:02x}")).await;
    assert_eq!(said(&again), used);
    assert_eq!(app.database.scalar("select count(*) from auth.users").await, 1);
}

#[tokio::test]
async fn knows_a_wallet_however_its_address_is_written() {
    let app = App::with(on, |app| app).await;
    let wallet = Wallet::new();
    let (plain, shouted) = (wallet.address(), wallet.address().to_uppercase().replace("0X", "0x"));
    let enters = async |address: &str| {
        let text = message("Ethereum", address, "app.example", SITE, "");
        let answer = enter(&app, "ethereum", &text, &wallet.sign(&text)).await;
        assert_eq!(said(&answer), (200, String::new()));
        answer.json()["user"].clone()
    };
    let first = enters(&shouted).await;
    assert_eq!(first["identities"][0]["id"], format!("web3:ethereum:{plain}"));
    assert_eq!(enters(&plain).await["id"], first["id"]);

    // GoTrue knows them by whatever the first message said, which may have been the address with its checksum.
    let mut one = [0; 32];
    one[31] = 1;
    let wallet = Wallet(SigningKey::from_slice(&one).unwrap());
    let known = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
    assert_eq!(wallet.address(), known.to_lowercase());
    app.database
        .run(&format!("update auth.identities set provider_id = 'web3:ethereum:{known}'"))
        .await;
    let text = message("Ethereum", &wallet.address(), "app.example", SITE, "");
    let answer = enter(&app, "ethereum", &text, &wallet.sign(&text)).await;
    assert_eq!(answer.json()["user"]["id"], first["id"]);
}

#[tokio::test]
async fn takes_no_message_for_another_site() {
    let app = App::with(on, |app| app).await;
    let wallet = Wallet::new();
    let address = wallet.address();
    let past = (Utc::now() - TimeDelta::minutes(1)).to_rfc3339();
    let other =
        "is using a Domain that does not match the one in URI which is not allowed on this server";
    for (domain, uri, more, wanted) in [
        // Signed on somebody else's page for one that runs on this machine.
        ("evil.example", "http://localhost:3000/", String::new(), other),
        ("localhost", "http://localhost:3000/", String::new(), other),
        ("app.example", SITE, format!("\nExpiration Time: {past}"), "is expired"),
    ] {
        let text = message("Ethereum", &address, domain, uri, &more);
        let answer = enter(&app, "ethereum", &text, &wallet.sign(&text)).await;
        assert_eq!(said(&answer), (400, format!("Signed Ethereum message {wanted}")));
    }
    let text = message("Ethereum", &address, "app.example", SITE, "\nURI: http://localhost:3000/");
    let twice = enter(&app, "ethereum", &text, &wallet.sign(&text)).await;
    assert_eq!(said(&twice), (400, "URI is there twice".into()));
    let text = message("Ethereum", &address, "localhost:3000", "http://localhost:3000/", "");
    let answer = enter(&app, "ethereum", &text, &wallet.sign(&text)).await;
    assert_eq!(said(&answer).0, 200);
}

#[tokio::test]
async fn reads_only_what_wallets_write() {
    let app = App::with(on, |app| app).await;
    let zeros = "0".repeat(130);
    let odd = "0".repeat(129);
    let words = "z".repeat(130);
    let hex = "signature must be 65 bytes long, encoded as a 130 character-long hexadecimal string";
    let wrong = "Signature does not match address in message";
    let text = message("Ethereum", &Wallet::new().address(), "app.example", SITE, "");
    for (signature, wanted) in [
        (&zeros, wrong),
        // No curve has a point there.
        (&format!("{}1b", "f".repeat(128)), wrong),
        (&format!("{}ff", "1".repeat(128)), wrong),
        (&odd, hex),
        (&words, hex),
    ] {
        let answer = enter(&app, "ethereum", &text, signature).await;
        assert_eq!(said(&answer), (400, wanted.into()));
    }
    // Every byte of a key is a part of one address alone.
    let one = format!("{}2", "1".repeat(31));
    for (address, known) in [
        (one.as_str(), true),
        (&format!("1{one}"), false),
        (&"z".repeat(44), false),
        (&"2".repeat(32), false),
        (&"0".repeat(40), false),
        ("abc", false),
    ] {
        let text = message("Solana", address, "app.example", SITE, "");
        let answer = enter(&app, "solana", &text, &"A".repeat(86)).await;
        let wanted = if known { wrong } else { "wallet address is not a valid Solana address" };
        assert_eq!(said(&answer), (400, wanted.into()), "{address}");
    }
}

#[tokio::test]
async fn lets_somebody_in_with_solana() {
    let app = App::with(on, |app| app).await;
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
    let bytes = key.public_key().as_ref();
    // What a number does not show is written out.
    let mut address = "1".repeat(bytes.iter().take_while(|byte| **byte == 0).count());
    let mut digits = vec![];
    for byte in bytes {
        let mut carry = u32::from(*byte);
        for digit in &mut digits {
            carry += *digit * 256;
            *digit = carry % 58;
            carry /= 58;
        }
        while carry > 0 {
            digits.push(carry % 58);
            carry /= 58;
        }
    }
    let letters = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    address.extend(digits.iter().rev().map(|digit| char::from(letters[*digit as usize])));
    let more = "\nChain ID: solana:devnet";
    let text = message("Solana", &address, "app.example", SITE, more);
    let text = text.replacen("\n\n", "\n\nCome in\n\n", 1);
    let signature = STANDARD.encode(key.sign(text.as_bytes()));
    let answer = enter(&app, "solana", &text, &signature).await;
    assert_eq!(said(&answer), (200, String::new()));
    let custom = &answer.json()["user"]["user_metadata"]["custom_claims"];
    assert_eq!(
        (&custom["statement"], &custom["network"]),
        (&json!("Come in"), &json!("solana:devnet"))
    );
}

#[tokio::test]
async fn says_what_is_wrong_with_a_message() {
    let app = App::with(on, |app| app).await;
    let address = Wallet::new().address();
    let good = message("Ethereum", &address, "app.example", SITE, "");
    let short = "message is too short";
    for (text, wanted) in [
        (String::from("x"), short),
        ("x".repeat(20 * 1024 + 1), "message must not exceed 20KB"),
        ("x".repeat(64), "message needs at least 6 lines, the third of them empty"),
        (
            format!(
                "{}{}",
                good.split_inclusive('\n').take(5).collect::<String>().trim_end(),
                " ".repeat(9)
            ),
            "message needs at least 6 lines",
        ),
        (format!("{good}\nmore"), "encountered unparsable line"),
    ] {
        assert_eq!(said(&enter(&app, "ethereum", &text, "").await), (400, wanted.into()));
    }
    for (chain, wanted) in [("dogecoin", 400), ("", 400)] {
        assert_eq!(
            said(&enter(&app, chain, &good, "").await),
            (wanted, "Unsupported chain".into())
        );
    }
    let one = |config: &mut Config| {
        on(config);
        config.wallets = vec![Chain::Solana];
    };
    let app = App::with(one, |app| app).await;
    let off = (422, "Ethereum Web3 provider is disabled".to_owned());
    assert_eq!(said(&enter(&app, "ethereum", &good, "").await), off);
    let app = App::start().await;
    let off = (422, "Web3 provider is disabled".to_owned());
    assert_eq!(said(&enter(&app, "ethereum", &good, "").await), off);
    assert_eq!("bitcoin".parse::<Chain>(), Err("want ethereum or solana"));
}

#[tokio::test]
async fn takes_a_message_only_while_it_is_new() {
    let app = App::with(on, |app| app).await;
    let wallet = Wallet::new();
    let at = |minutes: i64| (Utc::now() + TimeDelta::minutes(minutes)).to_rfc3339();
    let good = message("Ethereum", &wallet.address(), "app.example", SITE, "");
    let issued = good.split("Issued At: ").nth(1).unwrap().to_owned();
    for (text, wanted) in [
        (good.replace(&issued, &at(-11)), "was issued too long ago"),
        (good.replace(&issued, &at(11)), "was issued too far in the future"),
        (format!("{good}\nNot Before: {}", at(1)), "becomes valid in the future"),
        (good.replace("https", "http"), "is using URI which does not use HTTPS"),
        (
            good.replace(SITE, "https://evil.example"),
            "is using URI which is not allowed on this server, message was signed for another app",
        ),
    ] {
        let answer = enter(&app, "ethereum", &text, &wallet.sign(&text)).await;
        assert_eq!(said(&answer), (400, format!("Signed Ethereum message {wanted}")));
    }
    for (text, wanted) in [
        (good.replace(&issued, "now"), "Issued At is not a valid ISO8601 timestamp"),
        (good.replace("Issued At", "Issued"), "Issued At is not specified"),
        (good.replace("Version: 1", "Version: 2"), "Version value is not supported, expected 1"),
        (good.replace("URI: ", "URL: "), "URI is not specified"),
        (good.replace(SITE, "app"), "URI is not valid"),
        (format!("{good}\nChain ID: 0"), "Chain ID is not valid"),
        (good.replace("0x", "0y"), "wallet address is not a valid Ethereum address"),
        (
            good.replace("wants you", "asks you"),
            "message first line does not end in \" wants you to sign in with your Ethereum account:\"",
        ),
    ] {
        assert_eq!(said(&enter(&app, "ethereum", &text, "").await), (400, wanted.into()));
    }
}

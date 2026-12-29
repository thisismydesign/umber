//! A request's contents: taken out of Amazon's own framing, and held against all that was said of them. A mismatch
//! shows at the end, when what came before is still a draft.

use axum::body::Body;
use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::BoxStream;
use futures_util::{Stream, StreamExt, TryStreamExt};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::super::error::StorageError;
use super::super::objects::header;
use super::super::uploads::SILENCE;
use super::signature::{Claim, Signer, UNSIGNED, from_hex, hex, mismatch};

/// The longest line, and the most that may follow the last piece.
const MAX_LINE: usize = 512;
const MAX_TRAILER: usize = 4096;

fn invalid(message: &str) -> StorageError {
    StorageError::s3(400, "InvalidRequest", message)
}

/// Bytes the contents have without their framing.
pub fn length(headers: &HeaderMap) -> Result<u64, StorageError> {
    let length = header(headers, "x-amz-decoded-content-length");
    let length = length.or_else(|| header(headers, "content-length"));
    let missing = "You must provide the Content-Length HTTP header.";
    let length = length.and_then(|length| length.parse().ok());
    length.ok_or_else(|| StorageError::s3(411, "MissingContentLength", missing))
}

/// What a client said its contents come to.
struct Promise {
    kind: Kind,
    expected: Vec<u8>,
    refusal: &'static str,
}

pub enum Kind {
    Sha256(Sha256),
    Sha1(Sha1),
    Md5(Md5),
    /// The table and what it has come to; 32 bits wide or 64.
    Crc(&'static [u64; 256], u64, usize),
}

/// The headers that say one.
pub const CHECKSUMS: [&str; 5] = [
    "x-amz-checksum-crc32",
    "x-amz-checksum-crc32c",
    "x-amz-checksum-crc64nvme",
    "x-amz-checksum-sha1",
    "x-amz-checksum-sha256",
];

/// Reflected, as each of the kinds S3 knows is.
const fn table(polynomial: u64) -> [u64; 256] {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let (mut value, mut bit) = (n as u64, 0);
        while bit < 8 {
            value = if value & 1 == 1 { (value >> 1) ^ polynomial } else { value >> 1 };
            bit += 1;
        }
        table[n] = value;
        n += 1;
    }
    table
}
static CRC32: [u64; 256] = table(0xedb8_8320);
static CRC32C: [u64; 256] = table(0x82f6_3b78);
static CRC64: [u64; 256] = table(0x9a6c_9329_ac4b_c9b5);

impl Kind {
    /// By the word clients have for it, such as `CRC32`.
    pub fn named(name: &str) -> Option<Self> {
        Self::of(&format!("x-amz-checksum-{}", name.to_ascii_lowercase()))
    }

    pub fn of(header: &str) -> Option<Self> {
        Some(match header {
            "x-amz-checksum-crc32" => Self::Crc(&CRC32, 0xffff_ffff, 4),
            "x-amz-checksum-crc32c" => Self::Crc(&CRC32C, 0xffff_ffff, 4),
            "x-amz-checksum-crc64nvme" => Self::Crc(&CRC64, u64::MAX, 8),
            "x-amz-checksum-sha1" => Self::Sha1(Sha1::new()),
            "x-amz-checksum-sha256" => Self::Sha256(Sha256::new()),
            "content-md5" => Self::Md5(Md5::new()),
            _ => return None,
        })
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(hash) => hash.update(bytes),
            Self::Sha1(hash) => hash.update(bytes),
            Self::Md5(hash) => hash.update(bytes),
            Self::Crc(table, value, _) => {
                *value = bytes.iter().fold(*value, |value, byte| {
                    (value >> 8) ^ table[usize::from(value as u8 ^ byte)]
                });
            }
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha256(hash) => hash.finalize().to_vec(),
            Self::Sha1(hash) => hash.finalize().to_vec(),
            Self::Md5(hash) => hash.finalize().to_vec(),
            Self::Crc(_, value, width) => (!value).to_be_bytes()[8 - width..].to_vec(),
        }
    }
}

/// Whether it is the checksum of an empty body.
pub fn is_of_nothing(header: &str, sum: &str) -> bool {
    Kind::of(header).is_some_and(|kind| STANDARD.encode(kind.finish()) == sum)
}

/// How the pieces are signed, if they are.
struct Chain {
    signer: Signer,
    before: String,
    hash: Sha256,
    signature: String,
}

struct Reader {
    body: BoxStream<'static, Result<Bytes, axum::Error>>,
    buffer: BytesMut,
    /// Bytes left of the piece under way; without framing there is one piece.
    left: Option<u64>,
    framed: bool,
    trailer: bool,
    chain: Option<Chain>,
    promises: Vec<Promise>,
    /// The checksum that is to follow the contents.
    follows: Option<(String, Kind)>,
    length: u64,
    over: bool,
}

fn promises(headers: &HeaderMap) -> Result<Vec<Promise>, StorageError> {
    let mut promises = vec![];
    for (name, value) in headers {
        let Some(kind) = Kind::of(name.as_str()) else { continue };
        let expected = STANDARD.decode(value).map_err(|_| {
            StorageError::s3(400, "InvalidDigest", format!("The value of {name} is not valid"))
        })?;
        promises.push(Promise { kind, expected, refusal: "BadDigest" });
    }
    Ok(promises)
}

fn keep(promises: Vec<Promise>) -> Result<(), StorageError> {
    for Promise { kind, expected, refusal } in promises {
        if kind.finish() != expected {
            let message = "The contents are not what the request says they are.";
            return Err(StorageError::s3(400, refusal, message));
        }
    }
    Ok(())
}

/// Waits for a client, but not for ever.
pub async fn patiently<T>(next: impl Future<Output = T>) -> Result<T, StorageError> {
    tokio::time::timeout(SILENCE, next).await.map_err(|_| {
        let message = "Your socket connection to the server was not read from or written to \
                       within the timeout period.";
        StorageError::s3(400, "RequestTimeout", message)
    })
}

/// Contents of which nobody knows the size before they are over, but between which sizes it has to be.
pub fn unframed<E: std::fmt::Display>(
    headers: &HeaderMap,
    (least, most): (u64, u64),
    body: impl Stream<Item = Result<Bytes, E>>,
) -> Result<impl Stream<Item = Result<Bytes, StorageError>>, StorageError> {
    let start = (Box::pin(body), promises(headers)?, 0);
    Ok(futures_util::stream::try_unfold(start, move |(mut body, mut promises, size)| async move {
        let chunk = patiently(body.next()).await?.transpose();
        let Some(chunk) = chunk.map_err(|error| invalid(&error.to_string()))? else {
            if size < least {
                let message = "The object is smaller than the minimum allowed size";
                return Err(StorageError::s3(400, "EntityTooSmall", message));
            }
            keep(promises)?;
            return Ok(None);
        };
        let size = size + chunk.len() as u64;
        if size > most {
            return Err(StorageError::too_large());
        }
        for promise in &mut promises {
            promise.kind.update(&chunk);
        }
        Ok(Some((chunk, (body, promises, size))))
    }))
}

/// The contents as they are. `signer` is the one that checked the request's head.
pub fn read(
    headers: &HeaderMap,
    claim: &Claim,
    signer: Signer,
    body: Body,
) -> Result<impl Stream<Item = Result<Bytes, StorageError>> + use<>, StorageError> {
    let mut promises = promises(headers)?;
    let signed = |trailer| {
        let before = signer.seed.clone();
        (Some(Chain { signer, before, hash: Sha256::new(), signature: String::new() }), trailer)
    };
    let mut framed = true;
    let (chain, trailer) = match claim.payload.as_str() {
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => signed(false),
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => signed(true),
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER" => (None, true),
        payload => {
            framed = false;
            if payload != UNSIGNED {
                let expected = from_hex(payload).filter(|hash| hash.len() == 32);
                let expected =
                    expected.ok_or_else(|| invalid("x-amz-content-sha256 is not valid"))?;
                let refusal = "XAmzContentSHA256Mismatch";
                promises.push(Promise { kind: Kind::Sha256(Sha256::new()), expected, refusal });
            }
            (None, false)
        }
    };
    let follows = match header(headers, "x-amz-trailer").filter(|_| trailer) {
        Some(name) => {
            let name = name.trim().to_ascii_lowercase();
            let kind = Kind::of(&name).ok_or_else(|| invalid("x-amz-trailer is not supported"))?;
            Some((name, kind))
        }
        None => None,
    };
    let length = length(headers)?;
    let reader = Reader {
        body: body.into_data_stream().boxed(),
        buffer: BytesMut::new(),
        left: (!framed).then_some(length),
        framed,
        trailer,
        chain,
        promises,
        follows,
        length,
        over: false,
    };
    Ok(futures_util::stream::try_unfold(reader, |mut reader| async {
        Ok(reader.next().await?.map(|bytes| (bytes, reader)))
    }))
}

/// All of it, when it is known to be little.
pub async fn read_all(
    contents: impl Stream<Item = Result<Bytes, StorageError>>,
    limit: usize,
) -> Result<Vec<u8>, StorageError> {
    let all = contents.try_fold(vec![], |mut all: Vec<u8>, chunk| async move {
        all.extend_from_slice(&chunk);
        if all.len() > limit { Err(StorageError::too_large()) } else { Ok(all) }
    });
    all.await
}

impl Reader {
    /// Waits for more; false at the end.
    async fn more(&mut self) -> Result<bool, StorageError> {
        let chunk = patiently(self.body.next()).await?;
        let chunk = chunk.transpose().map_err(|error| invalid(&error.to_string()))?;
        if let Some(chunk) = &chunk {
            self.buffer.extend_from_slice(chunk);
        }
        Ok(chunk.is_some())
    }

    async fn line(&mut self) -> Result<String, StorageError> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|pair| pair == b"\r\n") {
                let line = String::from_utf8_lossy(&self.buffer[..end]).into_owned();
                self.buffer.advance(end + 2);
                return Ok(line);
            }
            if self.buffer.len() > MAX_LINE || !self.more().await? {
                return Err(incomplete());
            }
        }
    }

    async fn next(&mut self) -> Result<Option<Bytes>, StorageError> {
        loop {
            if self.over {
                return Ok(None);
            }
            match self.left {
                None => self.begin_piece().await?,
                Some(0) => self.end_piece().await?,
                Some(left) => {
                    if self.buffer.is_empty() && !self.more().await? {
                        return Err(incomplete());
                    }
                    let size = left.min(self.buffer.len() as u64);
                    let bytes = self.buffer.split_to(size as usize).freeze();
                    self.left = Some(left - size);
                    self.count(&bytes)?;
                    return Ok(Some(bytes));
                }
            }
        }
    }

    fn count(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        if self.framed {
            let left = self.length.checked_sub(bytes.len() as u64);
            self.length = left.ok_or_else(incomplete)?;
        }
        for promise in &mut self.promises {
            promise.kind.update(bytes);
        }
        if let Some((_, kind)) = &mut self.follows {
            kind.update(bytes);
        }
        if let Some(chain) = &mut self.chain {
            chain.hash.update(bytes);
        }
        Ok(())
    }

    /// `<size in hex>[;chunk-signature=<signature>]`
    async fn begin_piece(&mut self) -> Result<(), StorageError> {
        let line = self.line().await?;
        let (size, rest) = line.split_once(';').unwrap_or((&line, ""));
        let size = u64::from_str_radix(size, 16).map_err(|_| invalid("Invalid chunk size"))?;
        if let Some(chain) = &mut self.chain {
            chain.signature = rest.strip_prefix("chunk-signature=").unwrap_or_default().into();
        }
        self.left = Some(size);
        // The last is empty, and what follows it is not a line's end but the trailer.
        if size == 0 {
            self.check_piece()?;
            self.end().await?;
        }
        Ok(())
    }

    async fn end_piece(&mut self) -> Result<(), StorageError> {
        if !self.framed {
            return self.keep_promises();
        }
        if !self.line().await?.is_empty() {
            return Err(incomplete());
        }
        self.left = None;
        self.check_piece()
    }

    fn check_piece(&mut self) -> Result<(), StorageError> {
        let Some(chain) = &mut self.chain else { return Ok(()) };
        let (nothing, hash) = (hex(&Sha256::digest(b"")), hex(&chain.hash.finalize_reset()));
        if !chain.signer.check("PAYLOAD", &chain.before, &[&nothing, &hash], &chain.signature) {
            return Err(mismatch());
        }
        chain.before = std::mem::take(&mut chain.signature);
        Ok(())
    }

    async fn end(&mut self) -> Result<(), StorageError> {
        let mut lines = vec![];
        let mut size = 0;
        while self.trailer {
            let line = self.line().await?;
            size += line.len();
            if line.is_empty() {
                break;
            }
            if size > MAX_TRAILER {
                return Err(incomplete());
            }
            lines.push(line);
        }
        let said = |name: &str| {
            let mut fields = lines.iter().filter_map(|line| line.split_once(':'));
            fields.find(|(key, _)| key.trim().eq_ignore_ascii_case(name)).map(|(_, it)| it.trim())
        };
        if let Some((name, kind)) = self.follows.take() {
            let value = said(&name).ok_or_else(incomplete)?;
            let expected = STANDARD.decode(value).unwrap_or_default();
            self.promises.push(Promise { kind, expected, refusal: "BadDigest" });
            if let Some(chain) = &self.chain {
                let hash = hex(&Sha256::digest(format!("{name}:{value}\n")));
                let signature = said("x-amz-trailer-signature").unwrap_or_default();
                if !chain.signer.check("TRAILER", &chain.before, &[&hash], signature) {
                    return Err(mismatch());
                }
            }
        }
        if self.length != 0 {
            return Err(incomplete());
        }
        self.keep_promises()
    }

    fn keep_promises(&mut self) -> Result<(), StorageError> {
        self.over = true;
        keep(std::mem::take(&mut self.promises))
    }
}

fn incomplete() -> StorageError {
    let message =
        "You did not provide the number of bytes specified by the Content-Length HTTP header";
    StorageError::s3(400, "IncompleteBody", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn waits_for_nobody_for_ever() {
        let mut reader = Reader {
            body: futures_util::stream::pending().boxed(),
            buffer: BytesMut::new(),
            left: Some(1),
            framed: false,
            trailer: false,
            chain: None,
            promises: vec![],
            follows: None,
            length: 1,
            over: false,
        };
        assert_eq!(reader.next().await.unwrap_err().code, "RequestTimeout");
    }

    #[test]
    fn makes_tables() {
        assert_eq!(table(0xedb8_8320)[1], 0x7707_3096);
        assert_eq!(table(0x82f6_3b78)[255], 0xad7d_5351);
    }
}

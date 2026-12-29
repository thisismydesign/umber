//! Uploads by a form, as a page sends one without a script. What signs it is a policy: whoever has the key says in it
//! what the fields of the form may be, how large the file, and until when.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, Multipart, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, stream};
use serde_json::Value;
use url::Url;

use super::super::Storage;
use super::super::error::StorageError;
use super::super::files::check_name;
use super::super::objects::{short_text, shown};
use super::signature::{ALGORITHM, Claim};
use super::xml::Xml;
use super::{Ask, contents, document};

/// What the fields may come to, names and all.
const MOST: usize = 64 * 1024;
/// What is read before a file is found. For each field some of what follows is read too.
const AHEAD: usize = 1024 * 1024;
const LITTLE: usize = 1024;
/// Those a policy need not mention, beside any that begin with [`IGNORED`].
const SIGNING: [&str; 6] = [
    "policy",
    "x-amz-algorithm",
    "x-amz-credential",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-signature",
];
const IGNORED: &str = "x-ignore-";
/// Those that are for the form alone. What else there is stands for a header.
const OURS: [&str; 5] =
    ["bucket", "key", "redirect", "success_action_redirect", "success_action_status"];

/// By their names in small letters.
type Fields = BTreeMap<String, String>;

fn invalid(message: &str) -> StorageError {
    StorageError { message: message.into(), ..StorageError::invalid_signature() }
}

fn argument(message: &str) -> StorageError {
    StorageError::s3(400, "InvalidArgument", message)
}

/// How many bytes the file may have, if the policy allows such a form.
fn allowed(policy: &str, fields: &Fields, now: DateTime<Utc>) -> Result<(u64, u64), StorageError> {
    let policy = STANDARD.decode(policy).ok();
    let policy = policy.and_then(|policy| serde_json::from_slice::<Value>(&policy).ok());
    let policy = policy.ok_or_else(|| invalid("Invalid POST policy"))?;
    let ends = policy["expiration"].as_str().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
    if ends.ok_or_else(|| invalid("Invalid policy expiration"))? < now {
        return Err(StorageError::s3(400, "ExpiredToken", "The provided token has expired."));
    }
    let conditions = policy["conditions"].as_array();
    let mut covered: HashSet<String> = SIGNING.map(str::to_owned).into();
    let mut range = (0, u64::MAX);
    for condition in conditions.ok_or_else(|| invalid("Invalid policy conditions"))? {
        let unsupported = || invalid("Unsupported policy condition");
        let (kind, name, wanted) = match condition {
            Value::Object(one) if one.len() == 1 => {
                let (name, wanted) = one.iter().next().ok_or_else(unsupported)?;
                ("eq", name.as_str(), wanted)
            }
            Value::Array(three) => match three.as_slice() {
                [Value::String(kind), least, most]
                    if kind.eq_ignore_ascii_case("content-length-range") =>
                {
                    let (least, most) = (whole(least), whole(most));
                    range = least
                        .zip(most)
                        .filter(|(least, most)| least <= most)
                        .ok_or_else(|| invalid("Invalid content-length-range condition"))?;
                    continue;
                }
                [Value::String(kind), Value::String(name), wanted] => {
                    (&**kind, name.strip_prefix('$').ok_or_else(unsupported)?, wanted)
                }
                _ => return Err(unsupported()),
            },
            _ => return Err(unsupported()),
        };
        let name = name.to_ascii_lowercase();
        let wanted = wanted.as_str().map_or_else(|| wanted.to_string(), str::to_owned);
        let said = fields.get(&name);
        let holds = match kind {
            "eq" => said == Some(&wanted),
            // Of several types each has to be one.
            "starts-with" if name == "content-type" => said.is_some_and(|said| {
                said.trim_end_matches(',').split(',').all(|it| it.trim().starts_with(&wanted))
            }),
            "starts-with" => said.is_some_and(|said| said.starts_with(&wanted)),
            _ => return Err(unsupported()),
        };
        if !holds {
            let how = if kind == "eq" { "does not match" } else { "does not start as it has to" };
            let message = format!("Policy condition failed: \"{name}\" {how}");
            return Err(StorageError::denied(message));
        }
        covered.insert(name);
    }
    match fields.keys().find(|name| !covered.contains(*name) && !name.starts_with(IGNORED)) {
        Some(name) => {
            let message =
                format!("Policy condition failed: field \"{name}\" is not covered by the policy");
            Err(StorageError::denied(message))
        }
        None => Ok(range),
    }
}

/// S3 takes numbers in quotes as well.
fn whole(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

/// What the fields say of the file, as the headers of a request would.
fn headers(fields: &Fields) -> Result<HeaderMap, StorageError> {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        let name = match name.as_str() {
            "acl" => "x-amz-acl",
            "tagging" => "x-amz-tagging",
            name if SIGNING.contains(&name)
                || OURS.contains(&name)
                || name.starts_with(IGNORED) =>
            {
                continue;
            }
            name => name,
        };
        let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), HeaderValue::from_str(value))
        else {
            return Err(argument(&format!("The value of {name} is not valid")));
        };
        headers.insert(name, value);
    }
    Ok(headers)
}

/// A body that fails where `found` is not true after [`AHEAD`] bytes. The parser keeps what it has not come to, and takes
/// more whenever it looks at that, all there is; so until then it gets a little at a time.
fn little_by_little(body: Body, found: Arc<AtomicBool>) -> Body {
    let start = (body.into_data_stream(), Bytes::new(), 0);
    Body::from_stream(stream::unfold(start, move |(mut pieces, mut rest, given)| {
        let found = found.clone();
        async move {
            if !found.load(Relaxed) {
                if given > AHEAD {
                    let error = axum::Error::new("too much before the file");
                    return Some((Err(error), (pieces, rest, given)));
                }
                tokio::task::yield_now().await;
            }
            if rest.is_empty() {
                rest = match pieces.next().await? {
                    Ok(piece) => piece,
                    Err(error) => return Some((Err(error), (pieces, rest, given))),
                };
            }
            let most = if found.load(Relaxed) { rest.len() } else { rest.len().min(LITTLE) };
            let piece = rest.split_to(most);
            Some((Ok(piece), (pieces, rest, given + most)))
        }
    }))
}

/// Whether it is such a form, and not a request that is signed as others are.
pub fn is_one(request: &Request) -> bool {
    let headers = request.headers();
    let begins = |name, text: &str| {
        headers.get(name).is_some_and(|value| value.as_bytes().starts_with(text.as_bytes()))
    };
    begins(header::CONTENT_TYPE, "multipart/form-data")
        && !begins(header::AUTHORIZATION, ALGORITHM)
        && request.uri().query().is_none()
}

impl Storage {
    pub(super) async fn s3_form(
        &self,
        bucket: &str,
        request: Request,
    ) -> Result<Response, StorageError> {
        let key = self.s3_key()?;
        let (parts, body) = request.into_parts();
        let found = Arc::new(AtomicBool::new(false));
        let body = little_by_little(body, found.clone());
        let form = Multipart::from_request(Request::from_parts(parts.clone(), body), &()).await;
        let mut form = form.map_err(|error| argument(&error.to_string()))?;
        let mut fields = Fields::new();
        let mut room = MOST;
        let file = loop {
            let field = contents::patiently(form.next_field()).await?;
            let field = field.map_err(|error| argument(&error.to_string()))?;
            let field = field.ok_or_else(|| argument("The form has no file"))?;
            if field.name() == Some("file") || field.file_name().is_some() {
                break field;
            }
            let name = field.name().unwrap_or_default().to_ascii_lowercase();
            let value = contents::patiently(short_text(field)).await??;
            room = room
                .checked_sub(name.len() + value.len())
                .ok_or_else(|| argument("The fields before the file come to more than they may"))?;
            if fields.insert(name, value).is_some() {
                return Err(invalid("Duplicate form field in POST policy request"));
            }
        };
        found.store(true, Relaxed);
        fields.insert("bucket".into(), bucket.into());
        // Some browsers send the whole path.
        let file_name = file.file_name().unwrap_or_default().rsplit(['/', '\\']).next();
        let name = fields.get("key").ok_or_else(|| argument("The form has no key"))?;
        let name = name.replace("${filename}", file_name.unwrap_or_default());
        fields.insert("key".into(), name.clone());

        let claim = Claim::of_form(|name| fields.get(name).map(String::as_str))?;
        let policy = fields.get("policy").map_or("", String::as_str);
        let (caller, signer) =
            self.whose(&claim, key, |secret| Ok(claim.check_policy(policy, secret)))?;
        let range = allowed(policy, &fields, Utc::now())?;
        check_name(&name)?;
        let after = fields.get("success_action_redirect").or_else(|| fields.get("redirect"));
        let after = after.map(|url| Url::parse(url)).transpose();
        let after = after.map_err(|_| argument("The address to go on to is not valid"))?;

        let mut ask = Ask { parts, query: vec![], caller, claim, signer };
        ask.parts.headers = headers(&fields)?;
        ask.only(&[])?;
        let description = ask.description()?;
        let contents = contents::unframed(&ask.parts.headers, range, file)?;
        let shown = shown(&description.mime, None, description.encoding.as_deref());
        let target = ask.target(bucket, &name, "storage.s3.upload");
        let etag = self.write(&target, description, shown, contents).await?.etag;
        if let Some(mut url) = after {
            let query = [("bucket", bucket), ("key", &name), ("etag", &etag)];
            url.query_pairs_mut().extend_pairs(query);
            return Ok(
                (StatusCode::SEE_OTHER, [(header::LOCATION, url.to_string())]).into_response()
            );
        }
        let tag = [(header::ETAG, etag.clone())];
        Ok(match fields.get("success_action_status").map(String::as_str) {
            Some("201") => {
                let mut xml = Xml::new("PostResponse");
                xml.tag("Location", format!("{bucket}/{name}")).tag("Bucket", bucket);
                xml.tag("Key", &name).tag("ETag", etag);
                (StatusCode::CREATED, tag, document(xml.end("PostResponse"))).into_response()
            }
            Some("204") => (StatusCode::NO_CONTENT, tag).into_response(),
            _ => tag.into_response(),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn holds_only_so_much_before_there_is_a_file() {
        let found = Arc::new(AtomicBool::new(false));
        let body = |found: &Arc<AtomicBool>| {
            let body = little_by_little(Body::from(vec![0; 2 * AHEAD]), found.clone());
            body.into_data_stream().map(|piece| piece.map(|piece| piece.len()))
        };
        let mut pieces = Box::pin(body(&found));
        for _ in 0..=AHEAD / LITTLE {
            assert_eq!(pieces.next().await.unwrap().unwrap(), LITTLE);
        }
        assert!(pieces.next().await.unwrap().is_err());

        let mut pieces = Box::pin(body(&found));
        pieces.next().await.unwrap().unwrap();
        found.store(true, Relaxed);
        assert_eq!(pieces.next().await.unwrap().unwrap(), 2 * AHEAD - LITTLE);
        assert!(pieces.next().await.is_none());

        let cut = stream::iter([Err::<Bytes, _>("gone")]);
        let cut = little_by_little(Body::from_stream(cut), found);
        assert!(cut.into_data_stream().next().await.unwrap().is_err());
    }

    #[test]
    fn allows_what_the_policy_says() {
        let fields = [("key", "a/b"), ("content-type", "image/png, image/gif,"), ("n", "201")];
        let fields: Fields = fields.map(|(name, value)| (name.into(), value.into())).into();
        let ask = |policy: Value| {
            let policy = STANDARD.encode(policy.to_string());
            allowed(&policy, &fields, Utc::now()).map_err(|error| (error.code, error.message))
        };
        let with = |more: Value| {
            let mut conditions = json!([
                { "KEY": "a/b" }, ["starts-with", "$Content-Type", "image/"], { "n": 201 },
            ]);
            conditions.as_array_mut().unwrap().extend(more.as_array().unwrap().clone());
            ask(json!({ "expiration": "2100-01-01T00:00:00.000Z", "conditions": conditions }))
        };
        assert_eq!(with(json!([])), Ok((0, u64::MAX)));
        assert_eq!(with(json!([["Content-Length-Range", 1, "9"]])), Ok((1, 9)));
        for (condition, code) in [
            (json!(["content-length-range", 9, 1]), "InvalidSignature"),
            (json!(["content-length-range", -1, 1]), "InvalidSignature"),
            (json!(["starts-with", "key", "a"]), "InvalidSignature"),
            (json!(["ends-with", "$key", "b"]), "InvalidSignature"),
            (json!(["eq", "$key"]), "InvalidSignature"),
            (json!({ "key": "a/b", "n": 201 }), "InvalidSignature"),
            (json!("key"), "InvalidSignature"),
            (json!(["starts-with", "$key", "b"]), "AccessDenied"),
            (json!(["starts-with", "$content-type", "image/p"]), "AccessDenied"),
            (json!(["eq", "$key", "a"]), "AccessDenied"),
            (json!({ "none": "" }), "AccessDenied"),
        ] {
            assert_eq!(with(json!([condition])).unwrap_err().0, code, "{condition}");
        }
        let later = "2100-01-01T00:00:00Z";
        for (policy, code) in [
            (json!(1), "InvalidSignature"),
            (json!({ "conditions": [] }), "InvalidSignature"),
            (json!({ "expiration": later }), "InvalidSignature"),
            (json!({ "expiration": later, "conditions": [{ "key": "a/b" }] }), "AccessDenied"),
            (json!({ "expiration": "2020-01-01T00:00:00Z", "conditions": [] }), "ExpiredToken"),
        ] {
            assert_eq!(ask(policy.clone()).unwrap_err().0, code, "{policy}");
        }
        assert_eq!(allowed("?", &fields, Utc::now()).unwrap_err().message, "Invalid POST policy");
    }
}

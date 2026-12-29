//! What `X-Robots-Tag` may say: a wrong rule is one that no crawler follows.

use axum::http::{HeaderMap, HeaderValue};
use chrono::{DateTime, NaiveDate, NaiveDateTime};

use super::error::StorageError;
use super::objects::ROBOTS;

const RULES: [&str; 8] = [
    "all",
    "noindex",
    "nofollow",
    "none",
    "nosnippet",
    "indexifembedded",
    "notranslate",
    "noimageindex",
];
const UNTIL: &str = "unavailable_after";
/// Those that take a value.
const LIMITS: [&str; 4] = ["max-snippet", "max-image-preview", "max-video-preview", UNTIL];

/// So much goes back out beside an object's other headers.
const MAX: usize = 1024;

/// The header as it is to be kept, if it says anything.
pub fn read(headers: &HeaderMap) -> Result<Option<String>, StorageError> {
    let lines = headers.get_all(ROBOTS).iter().map(HeaderValue::to_str);
    let lines = lines.collect::<Result<Vec<_>, _>>().ok();
    let said = lines.map(|lines| lines.join(", ")).filter(|said| said.len() <= MAX);
    let said = said.ok_or_else(|| StorageError::robots("too long, or not ASCII"))?;
    check(&said).map_err(|problem| StorageError::robots(&problem))?;
    Ok(Some(said.trim().to_owned()).filter(|said| !said.is_empty()))
}

pub fn check(said: &str) -> Result<(), String> {
    let mut left = said.trim();
    while !left.is_empty() {
        let end = if left.starts_with(&format!("{UNTIL}:")) {
            // A date may hold a comma itself.
            let mut commas = left.match_indices(',').map(|(at, _)| at);
            commas.find(|at| begins_a_rule(left[at + 1..].trim_start()))
        } else {
            left.find(',')
        };
        let (rule, rest) = end.map_or((left, ""), |at| (&left[..at], &left[at + 1..]));
        check_one(rule.trim())?;
        left = rest.trim();
    }
    Ok(())
}

fn begins_a_rule(text: &str) -> bool {
    let word = text.split_once(':').map_or("", |(word, _)| word);
    RULES.iter().chain(&LIMITS).any(|rule| text.starts_with(rule))
        || !word.is_empty()
            && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// One rule, for every crawler or for the ones named before it.
fn check_one(mut rule: &str) -> Result<(), String> {
    if rule.is_empty() {
        return Err("X-Robots-Tag header contains empty rule".into());
    }
    while !RULES.contains(&rule) {
        let Some((name, value)) = rule.split_once(':') else {
            return Err(format!("Invalid X-Robots-Tag rule: {rule:?}"));
        };
        let (name, value) = (name.trim(), value.trim());
        if LIMITS.contains(&name) {
            return check_limit(name, value);
        }
        if value.is_empty() {
            return Err(format!("X-Robots-Tag user agent {name:?} has no rules specified"));
        }
        rule = value;
    }
    Ok(())
}

fn check_limit(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("X-Robots-Tag rule {name:?} requires a value"));
    }
    let (fits, wanted) = match name {
        UNTIL => (is_date(value), "a valid date"),
        "max-image-preview" => {
            (["none", "standard", "large"].contains(&value), "one of: none, standard, large")
        }
        _ => {
            let fits = value.parse().is_ok_and(|most: i64| most >= -1) && !value.starts_with('+');
            (fits, "an integer >= -1")
        }
    };
    let problem = || format!("X-Robots-Tag {name:?} value must be {wanted}, got: {value:?}");
    fits.then_some(()).ok_or_else(problem)
}

/// Any way of writing one that search engines name: ISO 8601, RFC 822 and RFC 850.
fn is_date(text: &str) -> bool {
    let text = text.split_once(", ").map_or(text, |(_, after_weekday)| after_weekday);
    let (rest, zone) = text.rsplit_once(' ').unwrap_or((text, ""));
    let digits = zone.trim_start_matches(['+', '-']);
    let has_zone = !zone.is_empty()
        && (zone.bytes().all(|b| b.is_ascii_uppercase())
            || digits.len() < zone.len() && digits.parse::<u16>().is_ok());
    let text = if has_zone { rest } else { text };
    let times = ["%d %b %Y %H:%M:%S", "%d %b %Y %H:%M", "%d-%b-%y %H:%M:%S"];
    let times = times.iter().chain(&["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%.f"]);
    let zoned = ["%Y-%m-%dT%H:%M:%S%.f%#z", "%Y-%m-%dT%H:%M%#z"];
    zoned.iter().any(|form| DateTime::parse_from_str(text, form).is_ok())
        || DateTime::parse_from_rfc3339(text).is_ok()
        || times.into_iter().any(|form| NaiveDateTime::parse_from_str(text, form).is_ok())
        || ["%d %b %Y", "%Y-%m-%d"].iter().any(|form| NaiveDate::parse_from_str(text, form).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_what_crawlers_follow() {
        for good in [
            "none",
            "noindex, nofollow,",
            "googlebot: noindex, otherbot: max-snippet: -1",
            "max-image-preview: large, max-video-preview:0",
            "unavailable_after: Friday, 25-Jun-10 15:00:00 PST, noindex",
            "unavailable_after: Fri, 25 Jun 2010 15:00:00 +0200, otherbot: none",
            "unavailable_after: 2027-01-01",
            "unavailable_after: 2027-01-01T00:00:00.5Z",
            "unavailable_after: 2027-01-01T00:00+02:00",
            "unavailable_after: 2027-01-01 00:00:00Z",
        ] {
            assert_eq!(check(good), Ok(()), "{good}");
        }
        for (bad, problem) in [
            ("noindx", "Invalid X-Robots-Tag rule: \"noindx\""),
            ("noindex,,none", "X-Robots-Tag header contains empty rule"),
            ("a:", "X-Robots-Tag user agent \"a\" has no rules specified"),
            ("max-snippet:", "X-Robots-Tag rule \"max-snippet\" requires a value"),
            (
                "max-snippet: +5",
                "X-Robots-Tag \"max-snippet\" value must be an integer >= -1, got: \"+5\"",
            ),
            (
                "max-video-preview: -2",
                "X-Robots-Tag \"max-video-preview\" value must be an integer >= -1, got: \"-2\"",
            ),
            (
                "max-image-preview: big",
                "X-Robots-Tag \"max-image-preview\" value must be one of: none, standard, large, got: \"big\"",
            ),
            (
                "unavailable_after: soon, or later",
                "X-Robots-Tag \"unavailable_after\" value must be a valid date, got: \"soon, or later\"",
            ),
        ] {
            assert_eq!(check(bad), Err(problem.into()));
        }
        let of = |lines: &[&str]| {
            let line = |line: &&str| {
                (ROBOTS.parse().unwrap(), HeaderValue::from_bytes(line.as_bytes()).unwrap())
            };
            read(&lines.iter().map(line).collect()).map_err(|refused| refused.error)
        };
        assert_eq!(of(&[" "]), Ok(None));
        assert_eq!(of(&["a: all", "b: none"]), Ok(Some("a: all, b: none".into())));
        for bad in [&["none", "x"][..], &["é"], &[&"none,".repeat(MAX)]] {
            assert_eq!(of(bad), Err("invalid_x_robots_tag"));
        }
    }
}

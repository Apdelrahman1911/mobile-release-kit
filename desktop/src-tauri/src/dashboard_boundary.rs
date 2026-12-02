//! Shared bounds for values crossing the two store dashboard IPC commands.
use crate::error::BridgeError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

pub(crate) type Fingerprint = [u8; 32];

pub(crate) fn fingerprint(parts: &[&[u8]]) -> Fingerprint {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

pub(crate) const REVIEW_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(crate) struct PreparedReply(Option<(Instant, Fingerprint)>);

impl PreparedReply {
    pub(crate) fn clear(&mut self) {
        self.0 = None;
    }
    pub(crate) fn record(&mut self, reply: Fingerprint) {
        self.0 = Some((Instant::now(), reply));
    }
    pub(crate) fn consume(&mut self, reply: Fingerprint) -> bool {
        self.consume_at(reply, Instant::now())
    }
    fn consume_at(&mut self, reply: Fingerprint, now: Instant) -> bool {
        self.0.take().is_some_and(|(time, expected)| {
            now.duration_since(time) < REVIEW_LIFETIME && reply == expected
        })
    }
}

fn credential_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "private key-----",
        "ya29.",
        "\"private_key\"",
        "\"client_secret\"",
        "\"access_token\"",
        "\"refresh_token\"",
        "github_pat_",
        "ghp_",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
        || lower.split_ascii_whitespace().any(|word| word == "bearer")
        || lower.contains("bearer ")
        || lower
            .split(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')))
            .any(|token| {
                token.find("eyj").is_some_and(|start| {
                    token[start..]
                        .split('.')
                        .take(3)
                        .filter(|part| !part.is_empty())
                        .count()
                        == 3
                })
            })
}

fn credential_key(key: &str) -> bool {
    let key: String = key
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| byte.to_ascii_lowercase() as char)
        .collect();
    matches!(
        key.as_str(),
        "key"
            | "keyid"
            | "issuerid"
            | "privatekeyid"
            | "token"
            | "jwt"
            | "apikey"
            | "authorization"
            | "credentials"
            | "password"
            | "secret"
            | "assertion"
            | "serviceaccount"
            | "clientemail"
            | "privatekey"
            | "privatekeybase64"
            | "accesstoken"
            | "refreshtoken"
            | "clientsecret"
            | "idtoken"
            | "bearertoken"
    )
}

// Inspect discarded fields as well. The wire parser bounds total bytes/nodes.
pub(crate) fn inspect(value: &Value, depth: usize) -> Result<(), BridgeError> {
    if depth > 16 {
        return Err(BridgeError::protocol());
    }
    match value {
        Value::Object(map) if map.len() <= 256 => {
            for (key, child) in map {
                if key.len() > 128 || credential_key(key) || credential_text(key) {
                    return Err(BridgeError::protocol());
                }
                inspect(child, depth + 1)?;
            }
        }
        Value::Array(array) if array.len() <= 5000 => {
            for child in array {
                inspect(child, depth + 1)?;
            }
        }
        Value::String(text)
            if text.len() <= 65536
                && !credential_text(text)
                && !text
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) =>
        {
            ()
        }
        Value::Null | Value::Number(_) | Value::Bool(_) => (),
        _ => return Err(BridgeError::protocol()),
    }
    Ok(())
}

// Only named fields survive, including inside objects in arrays. A scalar
// field with no child schema cannot be used to tunnel an arbitrary object.
pub(crate) fn project(value: &mut Value, shape: &str, fields: fn(&str) -> &'static str) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    let allowed = fields(shape);
    map.retain(|key, child| {
        if !allowed.split_ascii_whitespace().any(|field| field == key) {
            return false;
        }
        let child_fields = fields(key);
        match child {
            Value::Object(_) if !child_fields.is_empty() => project(child, key, fields),
            Value::Object(_) => return false,
            Value::Array(items) if !child_fields.is_empty() => {
                items.retain_mut(|item| {
                    if !item.is_object() {
                        return false;
                    }
                    project(item, key, fields);
                    true
                });
            }
            Value::Array(items) => {
                // Scalar lists in the two workers' schemas.
                if !matches!(
                    key.as_str(),
                    "appsIds"
                        | "appIds"
                        | "groupIds"
                        | "buildsIds"
                        | "appStoreVersionsIds"
                        | "appStoreVersionLocalizationsIds"
                        | "availableTerritories"
                        | "pricePointIds"
                        | "betaGroupsIds"
                        | "notesLocales"
                        | "roles"
                        | "endpoints"
                        | "limitations"
                        | "versionCodes"
                        | "countries"
                        | "urls"
                        | "googleGroups"
                        | "basePlanIds"
                        | "benefits"
                        | "offerTags"
                        | "sampleErrorReports"
                        | "authModes"
                        | "knownPackages"
                        | "bucketExamples"
                        | "areas"
                        | "availableMetrics"
                        | "unavailableMetrics"
                        | "warnings"
                ) {
                    return false;
                }
                items.retain(|item| item.is_string() || item.is_number());
            }
            _ => (),
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn play_dashboard_reply_binds_every_component_and_expires() {
        let parts: [&[u8]; 5] = [b"account", b"adc", b"com.example.app", b"review", b"text"];
        let expected = fingerprint(&parts);
        let mut slot = PreparedReply::default();
        for index in 0..parts.len() {
            let mut changed = parts;
            changed[index] = b"different";
            slot.record(expected);
            assert!(!slot.consume(fingerprint(&changed)));
            assert!(!slot.consume(expected));
        }
        slot.record(expected);
        assert!(slot.consume(expected));
        assert!(!slot.consume(expected));
        slot.record(expected);
        assert!(!slot.consume_at(expected, Instant::now() + REVIEW_LIFETIME));
    }
}

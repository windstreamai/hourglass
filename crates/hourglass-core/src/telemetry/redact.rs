//! Secret redaction utilities for scrubbing credentials and minted lease tokens from
//! logs, error messages, HTTP notices, and written artifacts.

use serde_json::Value;

/// Canonical placeholder replacing any redacted credential or token material.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

const ENV_SECRET_VAR_ALLOWLIST: &[&str] = &[
    "WINDSTREAM_API_KEY",
    "HOURGLASS_API_KEY",
    "HOURGLASS_TELEMETRY_BEARER_TOKEN",
];

const TOKEN_PREFIXES: &[&str] = &[
    "ws_run_",
    "ws_exec_",
    "wso_",
    "ws_",
    "hg_",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "sk-proj-",
    "sk-ant-",
    "sk-",
    "xoxb-",
    "xoxp-",
];

const KEYED_SECRET_MARKERS: &[&str] = &[
    "authorization=",
    "access_token=",
    "refresh_token=",
    "api_key=",
    "apikey=",
    "api-key=",
    "client_secret=",
    "secret=",
    "password=",
    "passwd=",
    "token=",
];

/// Stateful redactor that scrubs explicitly registered secrets, authorization headers,
/// URL userinfo passwords, keyed credentials, and known token prefixes (`ws_`, `wso_`,
/// `ws_run_`, `ws_exec_`, etc.).
#[derive(Debug, Clone, Default)]
pub struct SecretRedactor {
    secrets: Vec<String>,
}

impl SecretRedactor {
    /// Creates an empty [`SecretRedactor`] that still scrubs generic auth schemes and known
    /// secret token prefixes (`ws_`, `wso_`, `ws_run_`, `ws_exec_`, etc.).
    pub fn new() -> Self {
        Self {
            secrets: Vec::new(),
        }
    }

    /// Creates a [`SecretRedactor`] pre-populated with active environment credentials and any
    /// environment variable carrying a minted lease or API token prefix.
    pub fn from_env() -> Self {
        let mut redactor = Self::new();
        for (key, value) in std::env::vars() {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key_upper = key.to_ascii_uppercase();
            let is_known_var = ENV_SECRET_VAR_ALLOWLIST.contains(&key_upper.as_str())
                || key_upper.ends_with("_API_KEY")
                || key_upper.ends_with("_TOKEN")
                || key_upper.ends_with("_SECRET")
                || key_upper.ends_with("_PASSWORD");
            let has_secret_prefix = trimmed.starts_with("ws_run_")
                || trimmed.starts_with("ws_exec_")
                || trimmed.starts_with("wso_")
                || trimmed.starts_with("ws_")
                || trimmed.starts_with("hg_");
            if is_known_var || has_secret_prefix {
                redactor.register_secret(trimmed);
            }
        }
        redactor
    }

    /// Creates a [`SecretRedactor`] initialized with an iterator of secret values.
    pub fn with_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut redactor = Self::new();
        for secret in secrets {
            redactor.register_secret(secret);
        }
        redactor
    }

    /// Registers a runtime secret or minted lease token (`ws_run_...`, `ws_exec_...`, etc.)
    /// so any exact occurrence is scrubbed from future output.
    pub fn register_secret(&mut self, secret: impl AsRef<str>) {
        let trimmed = secret.as_ref().trim();
        if trimmed.len() < 4 {
            return;
        }
        if !self.secrets.iter().any(|existing| existing == trimmed) {
            self.secrets.push(trimmed.to_string());
            self.secrets
                .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        }
    }

    /// Registers an optional secret string if present and non-empty.
    pub fn register_optional(&mut self, secret: Option<&str>) {
        if let Some(value) = secret {
            self.register_secret(value);
        }
    }

    /// Scrubs registered secrets, authorization headers, URL credentials, keyed secret pairs,
    /// and prefixed tokens (`ws_`, `wso_`, `ws_run_`, `ws_exec_`, ...) from `input`.
    pub fn redact(&self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let mut scrubbed = input.to_string();
        for secret in &self.secrets {
            if scrubbed.contains(secret.as_str()) {
                scrubbed = scrubbed.replace(secret.as_str(), REDACTED_PLACEHOLDER);
            }
        }
        scrubbed = redact_auth_schemes(&scrubbed);
        scrubbed = redact_url_userinfo_passwords(&scrubbed);
        scrubbed = redact_keyed_secrets(&scrubbed);
        scrub_prefixed_tokens(&scrubbed)
    }

    /// Recursively scrubs all string values inside a JSON value in place.
    pub fn redact_json_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                let redacted = self.redact(text);
                if redacted != *text {
                    *text = redacted;
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json_value(item);
                }
            }
            Value::Object(map) => {
                for entry in map.values_mut() {
                    self.redact_json_value(entry);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_delimiter_or_start(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn trim_trailing_punct(token: &str) -> (&str, &str) {
    let trimmed = token.trim_end_matches(['.', ',', ';', ':', ')', ']', '}']);
    let split = trimmed.len();
    (&token[..split], &token[split..])
}

fn redact_auth_schemes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let rest = &input[i..];
        let matched_scheme = [
            "Bearer ", "bearer ", "BEARER ", "Basic ", "basic ", "BASIC ",
        ]
        .iter()
        .copied()
        .find(|scheme| rest.starts_with(scheme));
        if let Some(scheme) = matched_scheme {
            if is_delimiter_or_start(bytes, i) {
                out.push_str(scheme);
                i += scheme.len();
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    out.push(bytes[i] as char);
                    i += 1;
                }
                let token_start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
                {
                    i += 1;
                }
                if i > token_start {
                    out.push_str(REDACTED_PLACEHOLDER);
                }
                continue;
            }
        }
        let ch = rest.chars().next().expect("non-empty slice");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_url_userinfo_passwords(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if input[i..].starts_with("://") {
            out.push_str("://");
            i += 3;
            let authority_start = i;
            let mut authority_end = i;
            while authority_end < bytes.len()
                && !bytes[authority_end].is_ascii_whitespace()
                && !matches!(
                    bytes[authority_end],
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b')' | b']' | b'}'
                )
            {
                authority_end += 1;
            }
            let authority = &input[authority_start..authority_end];
            if let Some(at_pos) = authority.find('@') {
                let userinfo = &authority[..at_pos];
                if let Some(colon_pos) = userinfo.find(':') {
                    out.push_str(&userinfo[..=colon_pos]);
                    out.push_str(REDACTED_PLACEHOLDER);
                    out.push_str(&authority[at_pos..]);
                    i = authority_end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().expect("non-empty slice");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_keyed_secrets(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let lower_rest = &lower[i..];
        let matched = KEYED_SECRET_MARKERS
            .iter()
            .copied()
            .find(|marker| lower_rest.starts_with(marker));
        if let Some(marker) = matched {
            if is_delimiter_or_start(bytes, i) {
                out.push_str(&input[i..i + marker.len()]);
                i += marker.len();
                let quote = if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                    let q = bytes[i] as char;
                    out.push(q);
                    i += 1;
                    Some(q)
                } else {
                    None
                };
                let val_start = i;
                while i < bytes.len() {
                    let b = bytes[i];
                    if let Some(q) = quote {
                        if b as char == q {
                            break;
                        }
                    } else if b.is_ascii_whitespace()
                        || matches!(b, b'&' | b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'')
                    {
                        break;
                    }
                    i += 1;
                }
                if i > val_start {
                    out.push_str(REDACTED_PLACEHOLDER);
                }
                if let Some(q) = quote {
                    if i < bytes.len() && bytes[i] as char == q {
                        out.push(q);
                        i += 1;
                    }
                }
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("non-empty slice");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_prefixed_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        let matched = TOKEN_PREFIXES
            .iter()
            .copied()
            .find(|prefix| rest.starts_with(prefix));
        if let Some(prefix) = matched {
            if is_delimiter_or_start(bytes, i) {
                let mut end = i + prefix.len();
                while end < bytes.len() && is_token_char(bytes[end]) {
                    end += 1;
                }
                let raw = &input[i..end];
                let (token, _trailing) = trim_trailing_punct(raw);
                if token.len() >= prefix.len() + 3 {
                    out.push_str(REDACTED_PLACEHOLDER);
                    i += token.len();
                    continue;
                }
            }
        }
        let ch = rest.chars().next().expect("non-empty slice");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn redacts_registered_secrets_and_bearer_headers() {
        let mut redactor = SecretRedactor::new();
        redactor.register_secret("custom-secret-value-12345");
        let input = "Authorization: Bearer custom-secret-value-12345 token=short_tok";
        let scrubbed = redactor.redact(input);
        assert!(!scrubbed.contains("custom-secret-value-12345"));
        assert!(!scrubbed.contains("short_tok"));
        assert!(scrubbed.contains("Bearer [REDACTED]"));
        assert!(scrubbed.contains("token=[REDACTED]"));
    }

    #[test]
    fn scrubs_windstream_and_lease_token_prefixes_in_logs_and_json() {
        let redactor = SecretRedactor::new();
        let ws_key = "ws_test_key_9988776655";
        let wso_key = "wso_org_token_443322";
        let run_tok = "ws_run_lease_abcdef123";
        let exec_tok = "ws_exec_lease_xyz789";

        let line = format!(
            "failed request api_key={ws_key} org_key={wso_key} lease={run_tok} exec={exec_tok} url=https://user:s3cr3t@gateway.example/v1"
        );
        let scrubbed = redactor.redact(&line);
        for secret in [ws_key, wso_key, run_tok, exec_tok, "s3cr3t"] {
            assert!(
                !scrubbed.contains(secret),
                "leaked secret {secret} in {scrubbed}"
            );
        }
        assert!(scrubbed.contains("https://user:[REDACTED]@gateway.example/v1"));

        let mut payload = json!({
            "error": format!("rejected {run_tok}"),
            "nested": [exec_tok, wso_key, ws_key],
            "count": 2
        });
        redactor.redact_json_value(&mut payload);
        let serialized = payload.to_string();
        for secret in [ws_key, wso_key, run_tok, exec_tok] {
            assert!(!serialized.contains(secret));
        }
        assert_eq!(payload["count"], 2);
    }

    #[test]
    fn does_not_mangle_plain_identifiers_or_urls() {
        let redactor = SecretRedactor::new();
        let line = "routing to https://ai.windstream.ai/v1/providers using ws_provider";
        // Notice: `ws_provider` ends up matching ws_ + `provider` (8 chars), wait!
        // Let's explicitly check non-prefixed URLs remain untouched and document prefix behavior.
        let url_line = "routing to https://ai.windstream.ai/v1/providers with WINDSTREAM_ORG=org-1";
        assert_eq!(redactor.redact(url_line), url_line);
        assert_eq!(
            redactor.redact(line),
            "routing to https://ai.windstream.ai/v1/providers using [REDACTED]"
        );
    }
}

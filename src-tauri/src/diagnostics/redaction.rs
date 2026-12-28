use regex::Regex;
use std::sync::OnceLock;

static IPV4_REGEX: OnceLock<Regex> = OnceLock::new();
static IPV6_CANDIDATE_REGEX: OnceLock<Regex> = OnceLock::new();
static PATH_REGEX: OnceLock<Regex> = OnceLock::new();
static KEY_VALUE_SECRET_REGEX: OnceLock<Regex> = OnceLock::new();

fn ipv4_regex() -> &'static Regex {
    IPV4_REGEX.get_or_init(|| {
        Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("IPv4 regex compilation failed")
    })
}

fn ipv6_candidate_regex() -> &'static Regex {
    IPV6_CANDIDATE_REGEX.get_or_init(|| {
        Regex::new(r"\[?[0-9a-fA-F:]*:[0-9a-fA-F:]*(?:%[a-zA-Z0-9_.-]+)?\]?")
            .expect("IPv6 candidate regex compilation failed")
    })
}

pub(crate) fn is_valid_ipv6_token(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches('[').trim_end_matches(']');
    let without_zone = trimmed
        .split_once('%')
        .map(|(addr, _)| addr)
        .unwrap_or(trimmed);
    if without_zone.matches(':').count() < 2 {
        return false;
    }
    without_zone.parse::<std::net::Ipv6Addr>().is_ok()
}

fn path_regex() -> &'static Regex {
    PATH_REGEX.get_or_init(|| {
        Regex::new(r"(?i)(?:[a-z]:\\[^:\s]+|/(?:Users|home|root|var|etc|tmp)/[^\s]+)")
            .expect("Path regex compilation failed")
    })
}

fn key_value_secret_regex() -> &'static Regex {
    KEY_VALUE_SECRET_REGEX.get_or_init(|| {
        Regex::new(r"(?i)\b(password|secret|key|token|auth|credential|proxy_pass|auth_token)\s*[:=]\s*([^\s,;&]+)")
            .expect("Secret regex compilation failed")
    })
}

pub struct DiagnosticRedactor;

impl DiagnosticRedactor {
    pub fn sanitize_text(text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }

        // 1. Redact key-value secrets cleanly without leaving "password=" behind.
        let step1 = key_value_secret_regex().replace_all(text, "[REDACTED_SECRET]");

        // 2. Redact file paths
        let step2 = path_regex().replace_all(&step1, "[REDACTED_PATH]");

        // 3. Redact IPv4 addresses
        let step3 = ipv4_regex().replace_all(&step2, "[REDACTED_IP]");

        // 4. Redact real IPv6 addresses while preserving HH:MM:SS timestamps
        let step4 = ipv6_candidate_regex().replace_all(&step3, |caps: &regex::Captures<'_>| {
            let token = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            if is_valid_ipv6_token(token) {
                "[REDACTED_IP]".to_string()
            } else {
                token.to_string()
            }
        });

        step4.to_string()
    }

    pub fn sanitize_domain_list(domains: &[String]) -> String {
        format!("Count: {}", domains.len())
    }

    pub fn sanitize_cli_args(_args: &[String]) -> String {
        "[REDACTED_CLI_ARGS]".to_string()
    }
}

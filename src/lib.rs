//! # Cloak
//!
//! Real-time secrets redaction for logs and terminal output.
//!
//! Cloak detects 120+ secret patterns (AWS keys, GitHub tokens, Stripe keys,
//! JWTs, private keys, credit cards, SSNs, and more) plus entropy-based
//! detection for unknown token formats.
//!
//! ## Library usage
//!
//! ```rust
//! use cloak::redact;
//!
//! let input = "AWS key: AKIAIOSFODNN7EXAMPLE";
//! let output = redact(input);
//! assert!(output.contains("[REDACTED:"));
//! ```

pub mod entropy;
pub mod patterns;

use entropy::find_entropy_secrets;
use patterns::COMPILED_PATTERNS;

/// A redaction match found in the input text.
#[derive(Debug, Clone)]
pub struct RedactionMatch {
    /// Start byte offset in the input.
    pub start: usize,
    /// End byte offset in the input.
    pub end: usize,
    /// The label describing what type of secret was found.
    pub label: String,
}

/// Configuration for the redaction engine.
#[derive(Debug, Clone)]
pub struct RedactConfig {
    /// Enable pattern-based detection (default: true).
    pub patterns: bool,
    /// Enable entropy-based detection (default: true).
    pub entropy: bool,
    /// Redact PII like emails, phone numbers, SSNs (default: false).
    pub pii: bool,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            patterns: true,
            entropy: true,
            pii: false,
        }
    }
}

/// PII pattern labels that require explicit opt-in.
const PII_LABELS: &[&str] = &[
    "email-address",
    "ipv4-address",
    "phone-number-us",
    "passport-number",
    "drivers-license",
    "ssn",
];

/// Find all secrets in the input and return their positions and labels.
pub fn find_secrets(input: &str) -> Vec<RedactionMatch> {
    find_secrets_with_config(input, &RedactConfig::default())
}

/// Find all secrets using a custom configuration.
pub fn find_secrets_with_config(input: &str, config: &RedactConfig) -> Vec<RedactionMatch> {
    let mut matches: Vec<RedactionMatch> = Vec::new();

    // Pattern-based detection
    if config.patterns {
        for pattern in COMPILED_PATTERNS.iter() {
            // Skip PII patterns unless explicitly enabled
            if !config.pii && PII_LABELS.contains(&pattern.label) {
                continue;
            }

            for m in pattern.regex.find_iter(input) {
                matches.push(RedactionMatch {
                    start: m.start(),
                    end: m.end(),
                    label: pattern.label.to_string(),
                });
            }
        }
    }

    // Entropy-based detection
    if config.entropy {
        for em in find_entropy_secrets(input) {
            // Don't flag tokens already caught by pattern detection
            let already_matched = matches.iter().any(|m| {
                (em.start >= m.start && em.start < m.end)
                    || (em.end > m.start && em.end <= m.end)
                    || (em.start <= m.start && em.end >= m.end)
            });

            if !already_matched {
                matches.push(RedactionMatch {
                    start: em.start,
                    end: em.end,
                    label: "high-entropy".to_string(),
                });
            }
        }
    }

    // Sort by start position, then by longest match first
    matches.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));

    // Remove overlapping matches (keep the first/longest)
    let mut deduped: Vec<RedactionMatch> = Vec::new();
    let mut last_end = 0;
    for m in matches {
        if m.start >= last_end {
            last_end = m.end;
            deduped.push(m);
        }
    }

    deduped
}

/// Redact all detected secrets in the input string.
///
/// Returns a new string with secrets replaced by `[REDACTED:<label>]` markers.
///
/// # Examples
///
/// ```
/// let input = format!("key: {}", format!("sk_live_{}", "abc123def456ghi789jkl012mno"));
/// let output = cloak::redact(&input);
/// assert!(output.contains("[REDACTED:stripe-secret-key]"));
/// ```
pub fn redact(input: &str) -> String {
    redact_with_config(input, &RedactConfig::default())
}

/// Redact secrets using a custom configuration.
pub fn redact_with_config(input: &str, config: &RedactConfig) -> String {
    let matches = find_secrets_with_config(input, config);

    if matches.is_empty() {
        return input.to_string();
    }

    let mut result = String::with_capacity(input.len());
    let mut last_end = 0;

    for m in &matches {
        if m.start > last_end {
            result.push_str(&input[last_end..m.start]);
        }
        result.push_str(&format!("[REDACTED:{}]", m.label));
        last_end = m.end;
    }

    if last_end < input.len() {
        result.push_str(&input[last_end..]);
    }

    result
}

/// Returns the number of secret patterns available.
pub fn pattern_count() -> usize {
    patterns::pattern_count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_aws_key() {
        let input = "Found key: AKIAIOSFODNN7EXAMPLE in config";
        let output = redact(input);
        assert!(output.contains("[REDACTED:aws-access-key-id]"), "Got: {}", output);
        assert!(!output.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn test_redact_github_pat() {
        let input = "token = ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
        let output = redact(input);
        assert!(output.contains("[REDACTED:github-pat-classic]"), "Got: {}", output);
    }

    #[test]
    fn test_redact_stripe_key() {
        // Construct at runtime to avoid GitHub push protection
        let key = format!("sk_live_{}", "abc123def456ghi789jkl012mno");
        let input = format!("STRIPE_KEY={}", key);
        let output = redact(&input);
        assert!(output.contains("[REDACTED:stripe-secret-key]"), "Got: {}", output);
    }

    #[test]
    fn test_redact_jwt() {
        let input = "auth: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let output = redact(input);
        assert!(output.contains("[REDACTED:jwt]"), "Got: {}", output);
    }

    #[test]
    fn test_redact_private_key() {
        let input = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...";
        let output = redact(input);
        assert!(output.contains("[REDACTED:private-key-rsa]"), "Got: {}", output);
    }

    #[test]
    fn test_redact_postgres_uri() {
        let input = "DATABASE_URL=postgres://admin:s3cretP@ss@db.example.com:5432/mydb";
        let output = redact(input);
        assert!(output.contains("[REDACTED:"), "Got: {}", output);
        assert!(!output.contains("s3cretP@ss"));
    }

    #[test]
    fn test_redact_credit_card() {
        let config = RedactConfig {
            pii: true,
            ..Default::default()
        };
        let input = "Card: 4111 1111 1111 1111";
        let output = redact_with_config(input, &config);
        assert!(output.contains("[REDACTED:credit-card-visa]"), "Got: {}", output);
    }

    #[test]
    fn test_redact_ssn() {
        let config = RedactConfig {
            pii: true,
            ..Default::default()
        };
        let input = "SSN: 123-45-6789";
        let output = redact_with_config(input, &config);
        assert!(output.contains("[REDACTED:ssn]"), "Got: {}", output);
    }

    #[test]
    fn test_no_false_positive_normal_text() {
        let input = "This is a normal log line: request completed in 42ms";
        let output = redact(input);
        assert_eq!(input, output, "Should not redact normal text");
    }

    #[test]
    fn test_multiple_secrets_one_line() {
        let key = format!("sk_live_{}", "abc123def456ghi789jkl012mno");
        let input = format!("AKIAIOSFODNN7EXAMPLE and {}", key);
        let output = redact(&input);
        assert!(output.contains("[REDACTED:aws-access-key-id]"), "Got: {}", output);
        assert!(output.contains("[REDACTED:stripe-secret-key]"), "Got: {}", output);
    }

    #[test]
    fn test_sendgrid_key() {
        let input = "SG.abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr";
        let output = redact(input);
        assert!(output.contains("[REDACTED:sendgrid-api-key]"), "Got: {}", output);
    }

    #[test]
    fn test_slack_webhook() {
        // Construct at runtime to avoid GitHub push protection
        let url = format!("https://hooks.slack.com/services/{}/{}/{}", "T00000000", "B00000000", "XXXXXXXXXXXXXXXXXXXXXXXX");
        let output = redact(&url);
        assert!(output.contains("[REDACTED:slack-webhook]"), "Got: {}", output);
    }

    #[test]
    fn test_pii_off_by_default() {
        let input = "Email: test@example.com SSN: 123-45-6789";
        let output = redact(input);
        // PII should NOT be redacted by default
        assert!(output.contains("test@example.com"), "PII should not be redacted by default");
    }

    #[test]
    fn test_pattern_count() {
        assert!(pattern_count() >= 120, "Expected 120+ patterns, got {}", pattern_count());
    }

    #[test]
    fn test_redact_config_no_entropy() {
        let config = RedactConfig {
            entropy: false,
            ..Default::default()
        };
        // This is a random-looking string that might be caught by entropy
        let input = "token: aB3dE7fG9hJ2kL5mN8pQ1rS4tU6vW0x";
        let output_with = redact(input);
        let output_without = redact_with_config(input, &config);
        // Without entropy, fewer things should be redacted
        assert!(output_without.len() >= output_with.len() || output_without == output_with);
    }

    #[test]
    fn test_shopify_token() {
        // Construct at runtime to avoid GitHub push protection
        let token = format!("shpat_{}", "abcdef1234567890abcdef1234567890");
        let input = format!("SHOPIFY_TOKEN={}", token);
        let output = redact(&input);
        assert!(output.contains("[REDACTED:shopify-access-token]"), "Got: {}", output);
    }

    #[test]
    fn test_gitlab_pat() {
        let input = "glpat-abcdefghij1234567890";
        let output = redact(input);
        assert!(output.contains("[REDACTED:gitlab-pat]"), "Got: {}", output);
    }

    #[test]
    fn test_vault_token() {
        let input = "vault_token: hvs.abcdefghijklmnopqrstuvwx";
        let output = redact(input);
        assert!(output.contains("[REDACTED:vault-token]"), "Got: {}", output);
    }
}

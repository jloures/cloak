/// Shannon entropy-based detection for unknown high-entropy strings
/// that may be secrets but don't match any known pattern.

use regex::Regex;
use lazy_static::lazy_static;

/// Minimum length for a token to be considered for entropy analysis.
const MIN_TOKEN_LENGTH: usize = 16;

/// Minimum Shannon entropy (bits per character) to flag a token.
/// English text ~4.0, random base64 ~5.17, random hex ~4.0, random alphanumeric ~5.7
const ENTROPY_THRESHOLD: f64 = 4.5;

/// Minimum ratio of unique characters to total length.
const MIN_UNIQUE_RATIO: f64 = 0.4;

lazy_static! {
    /// Match contiguous high-entropy-candidate tokens (alphanumeric + common secret chars).
    static ref TOKEN_RE: Regex = Regex::new(r"[A-Za-z0-9+/=_\-]{16,}").unwrap();

    /// Common words / paths / UUIDs that are high entropy but not secrets.
    static ref FALSE_POSITIVE_RE: Regex = Regex::new(
        r"(?x)
        ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ |  # UUID
        ^[A-Za-z]+(?:[A-Z][a-z]+)+$ |                                       # camelCase words
        ^[a-z]+(?:_[a-z]+)+$ |                                               # snake_case words
        ^[a-z]+(?:-[a-z]+)+$ |                                               # kebab-case words
        ^(?:https?|ftp|ssh|git)://                                           # URLs
        "
    ).unwrap();
}

/// Calculate Shannon entropy of a string in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let len = s.len() as f64;
    let mut freq = [0u32; 256];

    for &b in s.as_bytes() {
        freq[b as usize] += 1;
    }

    freq.iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Count unique characters in a string.
fn unique_char_ratio(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut seen = [false; 256];
    let mut unique = 0;
    for &b in s.as_bytes() {
        if !seen[b as usize] {
            seen[b as usize] = true;
            unique += 1;
        }
    }
    unique as f64 / s.len() as f64
}

/// Check if a token looks like it could be a secret based on entropy analysis.
fn is_high_entropy_secret(token: &str) -> bool {
    if token.len() < MIN_TOKEN_LENGTH {
        return false;
    }

    // Skip known false positives
    if FALSE_POSITIVE_RE.is_match(token) {
        return false;
    }

    // Skip tokens that are all the same character class with low diversity
    if unique_char_ratio(token) < MIN_UNIQUE_RATIO {
        return false;
    }

    // Skip tokens that are all lowercase or all uppercase (likely words/identifiers)
    if token.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c == '-') {
        return false;
    }
    if token.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '-') {
        return false;
    }

    // Must contain mixed character classes (letters + digits at minimum)
    let has_upper = token.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = token.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let has_special = token.chars().any(|c| matches!(c, '+' | '/' | '=' | '_' | '-'));

    let class_count = [has_upper, has_lower, has_digit, has_special]
        .iter()
        .filter(|&&b| b)
        .count();

    if class_count < 2 {
        return false;
    }

    shannon_entropy(token) >= ENTROPY_THRESHOLD
}

/// A detected high-entropy token with its position in the input.
#[derive(Debug, Clone)]
pub struct EntropyMatch {
    pub start: usize,
    pub end: usize,
    pub token: String,
    pub entropy: f64,
}

/// Find all high-entropy tokens in the input that might be secrets.
pub fn find_entropy_secrets(input: &str) -> Vec<EntropyMatch> {
    TOKEN_RE
        .find_iter(input)
        .filter_map(|m| {
            let token = m.as_str();
            if is_high_entropy_secret(token) {
                Some(EntropyMatch {
                    start: m.start(),
                    end: m.end(),
                    token: token.to_string(),
                    entropy: shannon_entropy(token),
                })
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shannon_entropy_random() {
        // High entropy string (looks like a secret)
        let entropy = shannon_entropy("aB3dE7fG9hJ2kL5mN8pQ1rS4tU6vW0x");
        assert!(entropy > 4.0, "Expected high entropy, got {}", entropy);
    }

    #[test]
    fn test_shannon_entropy_low() {
        let entropy = shannon_entropy("aaaaaaaaaaaaaaaa");
        assert!(entropy < 1.0, "Expected low entropy, got {}", entropy);
    }

    #[test]
    fn test_detects_random_token() {
        let results = find_entropy_secrets("config: aB3dE7fG9hJ2kL5mN8pQ1rS4tU6vW0x end");
        assert!(!results.is_empty(), "Should detect high-entropy token");
    }

    #[test]
    fn test_ignores_regular_text() {
        let results = find_entropy_secrets("this is a regular log line with normal words");
        assert!(results.is_empty(), "Should not flag normal text");
    }

    #[test]
    fn test_ignores_uuid() {
        let results = find_entropy_secrets("request-id: 550e8400-e29b-41d4-a716-446655440000");
        // UUID should be filtered out by the false positive regex
        for r in &results {
            assert!(!r.token.contains("550e8400"), "Should not flag UUID as secret");
        }
    }

    #[test]
    fn test_ignores_snake_case() {
        let results = find_entropy_secrets("some_long_variable_name_here");
        assert!(results.is_empty(), "Should not flag snake_case identifiers");
    }
}

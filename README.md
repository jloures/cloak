# cloak

Real-time secrets redaction for logs and terminal output.

**130+ detection patterns** | **Entropy-based detection** | **Zero config** | **Pipe-friendly**

```
$ my-app 2>&1 | cloak
[2024-01-15 08:23:41] Connected to database at [REDACTED:postgres-uri]
[2024-01-15 08:23:42] Using API key [REDACTED:stripe-secret-key]
[2024-01-15 08:23:42] JWT token: [REDACTED:jwt]
[2024-01-15 08:23:43] AWS credentials loaded [REDACTED:aws-access-key-id]
```

## Why

Every DevOps team has leaked keys in CI logs. Every developer has accidentally committed a `.env` file. Cloak sits between your app and your terminal/log aggregator and redacts secrets before they're written anywhere.

- **CI/CD safety net** -- pipe build output through cloak before it hits your log aggregator
- **Local development** -- stop worrying about secrets in terminal scrollback
- **Log processing** -- clean historical logs before archival or sharing
- **Compliance** -- automatically redact PII (SSNs, credit cards, emails) with `--pii`

## Install

### From source (requires Rust)

```bash
cargo install --path .
```

### From crates.io

```bash
cargo install cloak
```

## Usage

### CLI (pipe filter)

```bash
# Pipe any command through cloak
my-app 2>&1 | cloak

# Redact a log file
cloak access.log

# Enable PII redaction (emails, SSNs, phone numbers)
cat logs.txt | cloak --pii

# Show stats on stderr
my-app 2>&1 | cloak --stats

# Disable entropy-based detection (patterns only)
my-app 2>&1 | cloak --no-entropy
```

### Library

Add to your `Cargo.toml`:

```toml
[dependencies]
cloak = "0.1"
```

```rust
use cloak::redact;

fn main() {
    let log_line = "Connecting to postgres://admin:s3cret@db.prod:5432/app";
    let safe = redact(log_line);
    println!("{}", safe);
    // Output: Connecting to [REDACTED:postgres-uri]
}
```

#### Advanced configuration

```rust
use cloak::{redact_with_config, RedactConfig};

let config = RedactConfig {
    patterns: true,     // regex-based pattern matching
    entropy: true,      // Shannon entropy detection
    pii: true,          // emails, SSNs, phone numbers, etc.
};

let output = redact_with_config("SSN: 123-45-6789", &config);
assert!(output.contains("[REDACTED:ssn]"));
```

#### Finding secrets without redacting

```rust
use cloak::find_secrets;

let matches = find_secrets("key: AKIAIOSFODNN7EXAMPLE");
for m in &matches {
    println!("Found {} at bytes {}..{}", m.label, m.start, m.end);
}
```

## What it detects

### Cloud providers
| Category | Patterns |
|----------|----------|
| **AWS** | Access key IDs, secret keys, session tokens, MWS keys, ARNs, RDS tokens, Cognito pool IDs, S3 presigned URLs |
| **GCP** | API keys, service accounts, OAuth tokens, Firebase keys/URLs, private key IDs |
| **Azure** | Storage keys, connection strings, client secrets, tenant IDs, SAS tokens, DevOps PATs |

### Source control & CI/CD
| Category | Patterns |
|----------|----------|
| **GitHub** | Fine-grained PATs, classic PATs, OAuth tokens, server-to-server tokens, Actions secrets |
| **GitLab** | Personal access tokens, pipeline tokens, runner tokens, CI tokens |
| **CI/CD** | CircleCI, Travis CI, Jenkins API tokens |

### Payment & Financial
| Category | Patterns |
|----------|----------|
| **Stripe** | Secret keys, publishable keys, test keys, restricted keys |
| **Cards** | Visa, Mastercard, Amex, Discover (with `--pii`) |
| **Other** | PayPal/Braintree, Square tokens |

### Communication & SaaS
| Category | Patterns |
|----------|----------|
| **Slack** | Bot tokens, user tokens, app tokens, webhooks |
| **Email** | SendGrid, Mailgun, Mailchimp, Postmark API keys |
| **Monitoring** | Datadog, New Relic, Sentry DSNs, PagerDuty |
| **Hosting** | Heroku, DigitalOcean, Vercel, Netlify, Docker |

### Auth & Crypto
| Category | Patterns |
|----------|----------|
| **Tokens** | JWTs, Bearer tokens, Basic Auth, OAuth tokens, session IDs |
| **Keys** | RSA, DSA, EC, OpenSSH, PGP private keys, certificates |
| **Hashes** | bcrypt, argon2, scrypt password hashes |
| **Vault** | HashiCorp Vault tokens, Terraform tokens |

### Databases
| Category | Patterns |
|----------|----------|
| **URIs** | PostgreSQL, MySQL, MongoDB, Redis, AMQP, JDBC |
| **Creds** | DB password env vars, connection strings |

### PII (opt-in with `--pii`)
| Category | Patterns |
|----------|----------|
| **Identity** | SSNs, passport numbers, driver's license numbers |
| **Contact** | Email addresses, US phone numbers, IPv4 addresses |

### AI & Developer tools
| Category | Patterns |
|----------|----------|
| **AI** | OpenAI, Anthropic, HuggingFace API keys |
| **Package registries** | npm, PyPI, RubyGems, NuGet tokens |
| **Other** | Discord bots/webhooks, Telegram bots, Shopify, Algolia, Cloudflare |

### Entropy-based detection

Cloak also uses Shannon entropy analysis to detect high-entropy strings that look like secrets but don't match any known pattern. This catches:

- Custom API keys and tokens
- Randomly generated passwords
- Base64-encoded secrets
- Hex-encoded cryptographic material

## Output format

Redacted secrets are replaced with labeled markers:

```
[REDACTED:aws-access-key-id]
[REDACTED:stripe-secret-key]
[REDACTED:jwt]
[REDACTED:high-entropy]
```

The label tells you exactly what type of secret was found, making it easy to audit and trace the source.

## CLI reference

```
cloak [OPTIONS] [FILE]

Arguments:
  [FILE]  Read from file instead of stdin

Options:
      --pii          Enable PII redaction (emails, phone numbers, SSNs)
      --no-entropy   Disable entropy-based detection
      --no-patterns  Disable pattern-based detection
  -s, --stats        Show statistics on stderr when done
  -h, --help         Print help
  -V, --version      Print version
```

## Performance

Cloak processes input line-by-line with buffered I/O, so it adds minimal latency to your pipeline. Pattern compilation happens once at startup via `lazy_static`.

## License

MIT

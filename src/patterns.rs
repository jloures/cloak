use lazy_static::lazy_static;
use regex::Regex;

/// A secret pattern definition with a regex and a human-readable label.
#[derive(Debug, Clone)]
pub struct SecretPattern {
    pub label: &'static str,
    pub regex: &'static str,
}

/// All known secret patterns organized by category.
/// 130 patterns covering cloud providers, SaaS tokens, credentials, PII, and more.
pub const PATTERNS: &[SecretPattern] = &[
    // ═══════════════════════════════════════════════════════════════
    // AWS (1-10)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "aws-access-key-id", regex: r#"(?:^|[^A-Z0-9])(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}(?:[^A-Z0-9]|$)"# },
    SecretPattern { label: "aws-secret-access-key", regex: r#"(?i)(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"# },
    SecretPattern { label: "aws-session-token", regex: r#"(?i)(?:aws_session_token|aws_security_token)\s*[:=]\s*['"]?[A-Za-z0-9/+=]{100,}"# },
    SecretPattern { label: "aws-mws-key", regex: r#"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"# },
    SecretPattern { label: "aws-arn", regex: r#"arn:aws:[a-z0-9\-]+:[a-z0-9\-]*:\d{12}:[a-zA-Z0-9\-_/.]+"# },
    SecretPattern { label: "aws-rds-token", regex: r#"(?i)rds_auth_token\s*[:=]\s*['"]?[A-Za-z0-9/+=]{100,}"# },
    SecretPattern { label: "aws-cognito-pool", regex: r#"(?i)(?:us|eu|ap|sa|ca|me|af)-(?:east|west|central|south|north|southeast|northeast)-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"# },
    SecretPattern { label: "aws-account-id", regex: r#"(?i)(?:account_id|aws_account)\s*[:=]\s*['"]?\d{12}['"]?"# },
    SecretPattern { label: "aws-lambda-env", regex: r#"(?i)AWS_LAMBDA_FUNCTION_NAME\s*[:=]\s*['"]?[a-zA-Z0-9_-]+"# },
    SecretPattern { label: "aws-s3-presigned", regex: r#"https://[a-zA-Z0-9.-]+\.s3\.amazonaws\.com/[^\s]+(?:X-Amz-Credential|X-Amz-Signature)[^\s]+"# },

    // ═══════════════════════════════════════════════════════════════
    // GitHub (11-18)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "github-pat-fine", regex: r#"github_pat_[0-9a-zA-Z_]{22}_[0-9a-zA-Z]{59}"# },
    SecretPattern { label: "github-pat-classic", regex: r#"ghp_[0-9a-zA-Z]{36}"# },
    SecretPattern { label: "github-oauth-token", regex: r#"gho_[0-9a-zA-Z]{36}"# },
    SecretPattern { label: "github-user-to-server", regex: r#"ghu_[0-9a-zA-Z]{36}"# },
    SecretPattern { label: "github-server-to-server", regex: r#"ghs_[0-9a-zA-Z]{36}"# },
    SecretPattern { label: "github-refresh-token", regex: r#"ghr_[0-9a-zA-Z]{36}"# },
    SecretPattern { label: "github-app-token", regex: r#"(?:v\d\.)?[0-9a-f]{40}"# },
    SecretPattern { label: "github-actions-secret", regex: r#"(?i)(?:GITHUB_TOKEN|GH_TOKEN|GITHUB_SECRET)\s*[:=]\s*['"]?[a-zA-Z0-9_-]{20,}"# },

    // ═══════════════════════════════════════════════════════════════
    // GitLab (19-22)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "gitlab-pat", regex: r#"glpat-[0-9a-zA-Z\-_]{20}"# },
    SecretPattern { label: "gitlab-pipeline-token", regex: r#"glptt-[0-9a-zA-Z\-_]{20,}"# },
    SecretPattern { label: "gitlab-runner-token", regex: r#"glrt-[0-9a-zA-Z\-_]{20,}"# },
    SecretPattern { label: "gitlab-ci-token", regex: r#"(?i)(?:CI_JOB_TOKEN|CI_DEPLOY_TOKEN)\s*[:=]\s*['"]?[a-zA-Z0-9_-]{20,}"# },

    // ═══════════════════════════════════════════════════════════════
    // Google / GCP (23-30)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "gcp-api-key", regex: r#"AIza[0-9A-Za-z\-_]{35}"# },
    SecretPattern { label: "gcp-service-account", regex: r#"[0-9]+-[0-9a-z]+@[a-z\-]+\.iam\.gserviceaccount\.com"# },
    SecretPattern { label: "gcp-oauth-token", regex: r#"ya29\.[0-9A-Za-z\-_]+"# },
    SecretPattern { label: "gcp-oauth-secret", regex: r#"(?i)(?:client_secret|google_client_secret)\s*[:=]\s*['"]?GOCSPX-[a-zA-Z0-9_-]+"# },
    SecretPattern { label: "firebase-key", regex: r#"(?i)(?:FIREBASE_API_KEY|firebase_key)\s*[:=]\s*['"]?AIza[0-9A-Za-z\-_]{35}"# },
    SecretPattern { label: "firebase-url", regex: r#"https://[a-z0-9-]+\.firebaseio\.com"# },
    SecretPattern { label: "gcp-private-key-id", regex: r#"(?i)"private_key_id"\s*:\s*"[0-9a-f]{40}""# },
    SecretPattern { label: "google-oauth-client-id", regex: r#"\d+-[a-z0-9]+\.apps\.googleusercontent\.com"# },

    // ═══════════════════════════════════════════════════════════════
    // Azure / Microsoft (31-36)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "azure-storage-key", regex: r#"(?i)(?:AccountKey|azure_storage_key|AZURE_STORAGE_ACCOUNT_KEY)\s*[:=]\s*['"]?[A-Za-z0-9+/=]{88}"# },
    SecretPattern { label: "azure-connection-string", regex: r#"(?i)DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}"# },
    SecretPattern { label: "azure-client-secret", regex: r#"(?i)(?:AZURE_CLIENT_SECRET|azure_secret)\s*[:=]\s*['"]?[a-zA-Z0-9~._-]{34,}"# },
    SecretPattern { label: "azure-tenant-id", regex: r#"(?i)(?:AZURE_TENANT_ID|tenant_id)\s*[:=]\s*['"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"# },
    SecretPattern { label: "azure-sas-token", regex: r#"(?:sv=\d{4}-\d{2}-\d{2}&[^&\s]+(?:sig|se|sp|spr)=[^&\s]+)"# },
    SecretPattern { label: "azure-devops-pat", regex: r#"(?i)(?:AZURE_DEVOPS_PAT|SYSTEM_ACCESSTOKEN)\s*[:=]\s*['"]?[a-z0-9]{52}"# },

    // ═══════════════════════════════════════════════════════════════
    // Stripe (37-40)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "stripe-secret-key", regex: r#"sk_live_[0-9a-zA-Z]{24,}"# },
    SecretPattern { label: "stripe-publishable-key", regex: r#"pk_live_[0-9a-zA-Z]{24,}"# },
    SecretPattern { label: "stripe-test-secret-key", regex: r#"sk_test_[0-9a-zA-Z]{24,}"# },
    SecretPattern { label: "stripe-restricted-key", regex: r#"rk_live_[0-9a-zA-Z]{24,}"# },

    // ═══════════════════════════════════════════════════════════════
    // Slack (41-45)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "slack-bot-token", regex: r#"xoxb-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24}"# },
    SecretPattern { label: "slack-user-token", regex: r#"xoxp-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24,}"# },
    SecretPattern { label: "slack-app-token", regex: r#"xapp-[0-9]{1,}-[A-Za-z0-9]+-[0-9]+-[a-z0-9]+"# },
    SecretPattern { label: "slack-webhook", regex: r#"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+"# },
    SecretPattern { label: "slack-config-token", regex: r#"xoxe\.xoxp-[0-9]+-[0-9]+-[0-9]+-[a-z0-9]+"# },

    // ═══════════════════════════════════════════════════════════════
    // JWT / Auth tokens (46-52)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "jwt", regex: r#"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"# },
    SecretPattern { label: "bearer-token", regex: r#"(?i)(?:bearer|token|authorization)\s+[a-zA-Z0-9\-_.~+/]{20,}"# },
    SecretPattern { label: "basic-auth", regex: r#"(?i)(?:basic)\s+[A-Za-z0-9+/=]{20,}"# },
    SecretPattern { label: "oauth-token", regex: r#"(?i)(?:access_token|refresh_token|oauth_token)\s*[:=]\s*['"]?[a-zA-Z0-9\-_.]{20,}"# },
    SecretPattern { label: "api-key-generic", regex: r#"(?i)(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['"]?[a-zA-Z0-9\-_.]{20,}"# },
    SecretPattern { label: "auth-header", regex: r#"(?i)(?:x-api-key|x-auth-token|x-access-token)\s*[:=]\s*['"]?[a-zA-Z0-9\-_.]{20,}"# },
    SecretPattern { label: "session-id", regex: r#"(?i)(?:session_id|sessionid|session_token|JSESSIONID|PHPSESSID|ASP\.NET_SessionId)\s*[:=]\s*['"]?[a-zA-Z0-9\-_.]{20,}"# },

    // ═══════════════════════════════════════════════════════════════
    // Private keys / Certificates (53-60)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "private-key-rsa", regex: r#"-----BEGIN RSA PRIVATE KEY-----"# },
    SecretPattern { label: "private-key-dsa", regex: r#"-----BEGIN DSA PRIVATE KEY-----"# },
    SecretPattern { label: "private-key-ec", regex: r#"-----BEGIN EC PRIVATE KEY-----"# },
    SecretPattern { label: "private-key-openssh", regex: r#"-----BEGIN OPENSSH PRIVATE KEY-----"# },
    SecretPattern { label: "private-key-generic", regex: r#"-----BEGIN PRIVATE KEY-----"# },
    SecretPattern { label: "private-key-encrypted", regex: r#"-----BEGIN ENCRYPTED PRIVATE KEY-----"# },
    SecretPattern { label: "pgp-private-key", regex: r#"-----BEGIN PGP PRIVATE KEY BLOCK-----"# },
    SecretPattern { label: "certificate", regex: r#"-----BEGIN CERTIFICATE-----"# },

    // ═══════════════════════════════════════════════════════════════
    // Database connection strings (61-68)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "postgres-uri", regex: r#"postgres(?:ql)?://[^\s:]+:[^\s@]+@[^\s]+"# },
    SecretPattern { label: "mysql-uri", regex: r#"mysql://[^\s:]+:[^\s@]+@[^\s]+"# },
    SecretPattern { label: "mongodb-uri", regex: r#"mongodb(?:\+srv)?://[^\s:]+:[^\s@]+@[^\s]+"# },
    SecretPattern { label: "redis-uri", regex: r#"redis://[^\s:]*:[^\s@]+@[^\s]+"# },
    SecretPattern { label: "amqp-uri", regex: r#"amqps?://[^\s:]+:[^\s@]+@[^\s]+"# },
    SecretPattern { label: "jdbc-uri", regex: r#"jdbc:[a-z]+://[^\s]+(?:password|pwd)\s*=\s*[^\s&]+"# },
    SecretPattern { label: "database-password", regex: r#"(?i)(?:DB_PASSWORD|DATABASE_PASSWORD|DB_PASS|PGPASSWORD|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD)\s*[:=]\s*['"]?[^\s'"]{8,}"# },
    SecretPattern { label: "connection-string", regex: r#"(?i)(?:Server|Data Source)\s*=[^;]+;\s*(?:User ID|uid)\s*=[^;]+;\s*(?:Password|pwd)\s*=[^;]+"# },

    // ═══════════════════════════════════════════════════════════════
    // Payment / Financial (69-76)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "credit-card-visa", regex: r#"\b4[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"# },
    SecretPattern { label: "credit-card-mastercard", regex: r#"\b5[1-5][0-9]{2}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"# },
    SecretPattern { label: "credit-card-amex", regex: r#"\b3[47][0-9]{2}[\s-]?[0-9]{6}[\s-]?[0-9]{5}\b"# },
    SecretPattern { label: "credit-card-discover", regex: r#"\b6(?:011|5[0-9]{2})[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"# },
    SecretPattern { label: "paypal-braintree-token", regex: r#"(?i)(?:access_token)\$production\$[a-z0-9]+"# },
    SecretPattern { label: "square-access-token", regex: r#"sq0atp-[0-9A-Za-z\-_]{22}"# },
    SecretPattern { label: "square-oauth-secret", regex: r#"sq0csp-[0-9A-Za-z\-_]{43}"# },
    SecretPattern { label: "braintree-key", regex: r#"(?i)(?:BRAINTREE_MERCHANT_ID|BRAINTREE_PUBLIC_KEY|BRAINTREE_PRIVATE_KEY)\s*[:=]\s*['"]?[a-zA-Z0-9]+"# },

    // ═══════════════════════════════════════════════════════════════
    // PII (77-82)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "ssn", regex: r#"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b"# },
    SecretPattern { label: "email-address", regex: r#"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"# },
    SecretPattern { label: "ipv4-address", regex: r#"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"# },
    SecretPattern { label: "phone-number-us", regex: r#"\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b"# },
    SecretPattern { label: "passport-number", regex: r#"(?i)(?:passport)\s*(?:number|no|#)?\s*[:=]\s*['"]?[A-Z0-9]{6,9}"# },
    SecretPattern { label: "drivers-license", regex: r#"(?i)(?:driver'?s?\s*license|DL)\s*(?:number|no|#)?\s*[:=]\s*['"]?[A-Z0-9]{5,15}"# },

    // ═══════════════════════════════════════════════════════════════
    // Twilio (83-85)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "twilio-account-sid", regex: r#"AC[a-z0-9]{32}"# },
    SecretPattern { label: "twilio-auth-token", regex: r#"(?i)(?:TWILIO_AUTH_TOKEN|twilio_token)\s*[:=]\s*['"]?[a-f0-9]{32}"# },
    SecretPattern { label: "twilio-api-key", regex: r#"SK[a-z0-9]{32}"# },

    // ═══════════════════════════════════════════════════════════════
    // SendGrid / Mailgun / Mailchimp (86-89)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "sendgrid-api-key", regex: r#"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}"# },
    SecretPattern { label: "mailgun-api-key", regex: r#"key-[a-zA-Z0-9]{32}"# },
    SecretPattern { label: "mailchimp-api-key", regex: r#"[a-f0-9]{32}-us\d{1,2}"# },
    SecretPattern { label: "postmark-token", regex: r#"(?i)(?:POSTMARK_SERVER_TOKEN|X-Postmark-Server-Token)\s*[:=]\s*['"]?[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"# },

    // ═══════════════════════════════════════════════════════════════
    // Heroku / DigitalOcean / Vercel / Netlify (90-95)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "heroku-api-key", regex: r#"(?i)(?:HEROKU_API_KEY|heroku_key)\s*[:=]\s*['"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"# },
    SecretPattern { label: "digitalocean-token", regex: r#"(?i)(?:DIGITALOCEAN_TOKEN|DO_TOKEN|dop_v1_)[a-f0-9]{64}"# },
    SecretPattern { label: "vercel-token", regex: r#"(?i)(?:VERCEL_TOKEN|vercel_token)\s*[:=]\s*['"]?[a-zA-Z0-9]{24}"# },
    SecretPattern { label: "netlify-token", regex: r#"(?i)(?:NETLIFY_AUTH_TOKEN|netlify_token)\s*[:=]\s*['"]?[a-zA-Z0-9_-]{40,}"# },
    SecretPattern { label: "docker-auth", regex: r#"(?i)"auth"\s*:\s*"[A-Za-z0-9+/=]{20,}""# },
    SecretPattern { label: "npm-token", regex: r#"(?:npm_[a-zA-Z0-9]{36}|//registry\.npmjs\.org/:_authToken=[^\s]+)"# },

    // ═══════════════════════════════════════════════════════════════
    // Datadog / New Relic / Sentry (96-100)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "datadog-api-key", regex: r#"(?i)(?:DD_API_KEY|DATADOG_API_KEY|dd_api_key)\s*[:=]\s*['"]?[a-f0-9]{32}"# },
    SecretPattern { label: "datadog-app-key", regex: r#"(?i)(?:DD_APP_KEY|DATADOG_APP_KEY)\s*[:=]\s*['"]?[a-f0-9]{40}"# },
    SecretPattern { label: "newrelic-key", regex: r#"(?i)(?:NEW_RELIC_LICENSE_KEY|NEWRELIC_KEY|NR_LICENSE_KEY)\s*[:=]\s*['"]?[a-f0-9]{40}"# },
    SecretPattern { label: "sentry-dsn", regex: r#"https://[a-f0-9]{32}@[a-z0-9.-]+\.ingest\.sentry\.io/\d+"# },
    SecretPattern { label: "pagerduty-key", regex: r#"(?i)(?:PAGERDUTY_API_KEY|PD_API_KEY)\s*[:=]\s*['"]?[a-zA-Z0-9+/=]{20}"# },

    // ═══════════════════════════════════════════════════════════════
    // Shopify / Algolia / Cloudflare (101-106)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "shopify-access-token", regex: r#"shpat_[a-f0-9]{32}"# },
    SecretPattern { label: "shopify-shared-secret", regex: r#"shpss_[a-f0-9]{32}"# },
    SecretPattern { label: "shopify-private-app", regex: r#"shppa_[a-f0-9]{32}"# },
    SecretPattern { label: "algolia-api-key", regex: r#"(?i)(?:ALGOLIA_API_KEY|algolia_key)\s*[:=]\s*['"]?[a-f0-9]{32}"# },
    SecretPattern { label: "cloudflare-api-key", regex: r#"(?i)(?:CF_API_KEY|CLOUDFLARE_API_KEY)\s*[:=]\s*['"]?[a-f0-9]{37}"# },
    SecretPattern { label: "cloudflare-api-token", regex: r#"(?i)(?:CF_API_TOKEN|CLOUDFLARE_API_TOKEN)\s*[:=]\s*['"]?[a-zA-Z0-9_-]{40}"# },

    // ═══════════════════════════════════════════════════════════════
    // HashiCorp / Vault (107-109)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "vault-token", regex: r#"(?:hvs\.[a-zA-Z0-9_-]{24,}|s\.[a-zA-Z0-9]{24})"# },
    SecretPattern { label: "vault-batch-token", regex: r#"hvb\.[a-zA-Z0-9_-]{100,}"# },
    SecretPattern { label: "terraform-token", regex: r#"(?i)(?:TF_TOKEN|TERRAFORM_TOKEN|atlas_token)\s*[:=]\s*['"]?[a-zA-Z0-9._-]{14,}"# },

    // ═══════════════════════════════════════════════════════════════
    // Encryption / Hashing artifacts (110-113)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "password-hash-bcrypt", regex: r#"\$2[aby]?\$\d{1,2}\$[./A-Za-z0-9]{53}"# },
    SecretPattern { label: "password-hash-argon2", regex: r#"\$argon2(?:id|i|d)\$[^\s]+"# },
    SecretPattern { label: "password-hash-scrypt", regex: r#"\$scrypt\$[^\s]+"# },
    SecretPattern { label: "hex-encoded-secret", regex: r#"(?i)(?:secret|password|key|token|salt|hash)_?(?:hex)?\s*[:=]\s*['"]?[0-9a-f]{64}['"]?"# },

    // ═══════════════════════════════════════════════════════════════
    // Misc SaaS & CI (114-126)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "discord-bot-token", regex: r#"(?:MTA|MTE|MTI|NDE|NTE|NjE|NzE|ODE|OTE)[a-zA-Z0-9_-]{59,68}\.[a-zA-Z0-9_-]{6}\.[a-zA-Z0-9_-]{27,}"# },
    SecretPattern { label: "discord-webhook", regex: r#"https://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[a-zA-Z0-9_-]+"# },
    SecretPattern { label: "telegram-bot-token", regex: r#"\d{8,10}:[a-zA-Z0-9_-]{35}"# },
    SecretPattern { label: "openai-api-key", regex: r#"sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}"# },
    SecretPattern { label: "anthropic-api-key", regex: r#"sk-ant-[a-zA-Z0-9\-_]{80,}"# },
    SecretPattern { label: "huggingface-token", regex: r#"hf_[a-zA-Z0-9]{34}"# },
    SecretPattern { label: "circleci-token", regex: r#"(?i)(?:CIRCLECI_TOKEN|CIRCLE_TOKEN)\s*[:=]\s*['"]?[a-f0-9]{40}"# },
    SecretPattern { label: "travis-ci-token", regex: r#"(?i)(?:TRAVIS_TOKEN|TRAVIS_API_TOKEN)\s*[:=]\s*['"]?[a-zA-Z0-9]{20,}"# },
    SecretPattern { label: "jenkins-api-token", regex: r#"(?i)(?:JENKINS_TOKEN|JENKINS_API_TOKEN)\s*[:=]\s*['"]?[a-f0-9]{32,}"# },
    SecretPattern { label: "sonarqube-token", regex: r#"(?:squ_|sqp_)[a-f0-9]{40}"# },
    SecretPattern { label: "pypi-token", regex: r#"pypi-[a-zA-Z0-9_-]{100,}"# },
    SecretPattern { label: "rubygems-api-key", regex: r#"rubygems_[a-f0-9]{48}"# },
    SecretPattern { label: "nuget-api-key", regex: r#"oy2[a-z0-9]{43}"# },

    // ═══════════════════════════════════════════════════════════════
    // Generic password patterns (127-130)
    // ═══════════════════════════════════════════════════════════════
    SecretPattern { label: "password-in-url", regex: r#"[a-zA-Z]+://[^/\s:]+:[^/\s@]+@[^\s]+"# },
    SecretPattern { label: "password-assignment", regex: r#"(?i)(?:password|passwd|pwd|pass)\s*[:=]\s*['"][^\s'"]{8,}['"]"# },
    SecretPattern { label: "secret-assignment", regex: r#"(?i)(?:secret|token|api_key|apikey|access_key|auth_token)\s*[:=]\s*['"][^\s'"]{16,}['"]"# },
    SecretPattern { label: "env-secret", regex: r#"(?i)(?:SECRET_KEY|ENCRYPTION_KEY|SIGNING_KEY|MASTER_KEY)\s*[:=]\s*['"]?[a-zA-Z0-9+/=_-]{20,}"# },
];

/// Compiled patterns ready for matching.
pub struct CompiledPattern {
    pub label: &'static str,
    pub regex: Regex,
}

lazy_static! {
    pub static ref COMPILED_PATTERNS: Vec<CompiledPattern> = {
        PATTERNS
            .iter()
            .filter_map(|p| {
                match Regex::new(p.regex) {
                    Ok(re) => Some(CompiledPattern {
                        label: p.label,
                        regex: re,
                    }),
                    Err(_) => None,
                }
            })
            .collect()
    };
}

/// Returns the number of compiled patterns available.
pub fn pattern_count() -> usize {
    COMPILED_PATTERNS.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_patterns_compile() {
        for p in PATTERNS {
            Regex::new(p.regex).unwrap_or_else(|e| {
                panic!("Pattern '{}' failed to compile: {}", p.label, e);
            });
        }
    }

    #[test]
    fn test_pattern_count() {
        assert!(pattern_count() >= 120, "Expected 120+ patterns, got {}", pattern_count());
    }

    #[test]
    fn test_unique_labels() {
        let mut labels: Vec<&str> = PATTERNS.iter().map(|p| p.label).collect();
        labels.sort();
        labels.dedup();
        assert_eq!(labels.len(), PATTERNS.len(), "Duplicate pattern labels found");
    }
}

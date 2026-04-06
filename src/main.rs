use clap::Parser;
use std::io::{self, BufRead, Write};

use cloak::{redact_with_config, RedactConfig};

/// Real-time secrets redaction for logs and terminal output.
///
/// Pipe any command's output through cloak to automatically redact secrets:
///     my-app 2>&1 | cloak
///
/// Detects 120+ secret patterns including AWS keys, GitHub tokens, Stripe keys,
/// JWTs, private keys, credit cards, SSNs, and more. Also performs entropy-based
/// detection for unknown token formats.
#[derive(Parser, Debug)]
#[command(name = "cloak", version, about, long_about = None)]
struct Cli {
    /// Enable PII redaction (emails, phone numbers, SSNs)
    #[arg(long, default_value_t = false)]
    pii: bool,

    /// Disable entropy-based detection
    #[arg(long, default_value_t = false)]
    no_entropy: bool,

    /// Disable pattern-based detection
    #[arg(long, default_value_t = false)]
    no_patterns: bool,

    /// Show statistics on stderr when done
    #[arg(long, short, default_value_t = false)]
    stats: bool,

    /// Read from file instead of stdin
    #[arg(value_name = "FILE")]
    file: Option<String>,
}

fn main() {
    let cli = Cli::parse();

    let config = RedactConfig {
        patterns: !cli.no_patterns,
        entropy: !cli.no_entropy,
        pii: cli.pii,
    };

    let mut total_lines: u64 = 0;
    let mut redacted_lines: u64 = 0;

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    let result = if let Some(ref path) = cli.file {
        process_file(path, &config, &mut out, &mut total_lines, &mut redacted_lines)
    } else {
        process_stdin(&config, &mut out, &mut total_lines, &mut redacted_lines)
    };

    if let Err(e) = result {
        // Broken pipe is expected when piping to head, grep, etc.
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("cloak: {}", e);
            std::process::exit(1);
        }
    }

    if cli.stats {
        eprintln!(
            "cloak: processed {} lines, {} contained secrets",
            total_lines, redacted_lines
        );
    }
}

fn process_stdin(
    config: &RedactConfig,
    out: &mut impl Write,
    total_lines: &mut u64,
    redacted_lines: &mut u64,
) -> io::Result<()> {
    let stdin = io::stdin();
    let reader = stdin.lock();
    process_reader(reader, config, out, total_lines, redacted_lines)
}

fn process_file(
    path: &str,
    config: &RedactConfig,
    out: &mut impl Write,
    total_lines: &mut u64,
    redacted_lines: &mut u64,
) -> io::Result<()> {
    let file = std::fs::File::open(path)?;
    let reader = io::BufReader::new(file);
    process_reader(reader, config, out, total_lines, redacted_lines)
}

fn process_reader(
    reader: impl BufRead,
    config: &RedactConfig,
    out: &mut impl Write,
    total_lines: &mut u64,
    redacted_lines: &mut u64,
) -> io::Result<()> {
    for line in reader.lines() {
        let line = line?;
        let redacted = redact_with_config(&line, config);

        *total_lines += 1;
        if redacted != line {
            *redacted_lines += 1;
        }

        writeln!(out, "{}", redacted)?;
    }
    Ok(())
}

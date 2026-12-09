//! `adp-relay-probe` command line. Arguments are parsed manually (no clap).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use adp_relay_probe::probe::{self, Coordinate, ProbeConfig};
use adp_relay_probe::report::render_markdown;
use nostr_sdk::{Keys, PublicKey, ToBech32};

const USAGE: &str = "\
adp-relay-probe: relay compatibility diagnostic for ADP event kinds

USAGE:
    adp-relay-probe [options]

OPTIONS:
    --relay <url>              Relay to probe (repeatable)
    --default-sets             Add the Arcadestr client trusted set and the
                               adp-server default relays (deduplicated)
    --kinds <csv>              Kinds to query
                               (default 30402,30403,30404,1035,1020,1030,1031,10002)
    --author <hex|npub>        Restrict kind queries to this author
    --coordinate <k:pk:d>      Compare an addressable coordinate across relays
                               (repeatable)
    --monitor-relay <url>      Query NIP-66 kind 30166 from this monitor relay
                               (repeatable; NIP-66 is skipped if absent)
    --timeout-ms <n>           Per-operation timeout (default 8000)
    --publish                  Opt-in publication test (default off)
    --test-key <hex secret>    Throwaway key for --publish (default: ephemeral).
                               NEVER use a production key.
    --json <path>              Write the JSON report to <path>
    --markdown <path>          Write the Markdown report to <path>
                               (stdout if neither --json nor --markdown)
    --help                     Show this help
";

const DEFAULT_TIMEOUT_MS: u64 = 8000;

#[derive(Default)]
struct Args {
    relays: Vec<String>,
    default_sets: bool,
    kinds: Option<Vec<u16>>,
    author: Option<String>,
    coordinates: Vec<String>,
    monitor_relays: Vec<String>,
    timeout_ms: Option<u64>,
    publish: bool,
    test_key: Option<String>,
    json: Option<PathBuf>,
    markdown: Option<PathBuf>,
    help: bool,
}

fn parse_kinds(csv: &str) -> Result<Vec<u16>, String> {
    let mut kinds = Vec::new();
    for part in csv.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let kind = part
            .parse::<u16>()
            .map_err(|_| format!("invalid kind: {part}"))?;
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    if kinds.is_empty() {
        return Err("--kinds needs at least one kind".into());
    }
    Ok(kinds)
}

fn parse_args<I: IntoIterator<Item = String>>(raw: I) -> Result<Args, String> {
    let mut args = Args::default();
    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        // Accept both `--flag value` and `--flag=value`.
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => {
                (flag.to_string(), Some(value.to_string()))
            }
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            match inline.clone() {
                Some(value) => Ok(value),
                None => iter.next().ok_or_else(|| format!("{name} needs a value")),
            }
        };
        match flag.as_str() {
            "--relay" => args.relays.push(value("--relay")?),
            "--default-sets" => args.default_sets = true,
            "--kinds" => args.kinds = Some(parse_kinds(&value("--kinds")?)?),
            "--author" => args.author = Some(value("--author")?),
            "--coordinate" => args.coordinates.push(value("--coordinate")?),
            "--monitor-relay" => args.monitor_relays.push(value("--monitor-relay")?),
            "--timeout-ms" => {
                let raw = value("--timeout-ms")?;
                let ms = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|ms| *ms > 0)
                    .ok_or_else(|| format!("invalid --timeout-ms: {raw}"))?;
                args.timeout_ms = Some(ms);
            }
            "--publish" => args.publish = true,
            "--test-key" => args.test_key = Some(value("--test-key")?),
            "--json" => args.json = Some(PathBuf::from(value("--json")?)),
            "--markdown" => args.markdown = Some(PathBuf::from(value("--markdown")?)),
            "--help" | "-h" => args.help = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(args)
}

/// Only a 64-character hex secret is accepted, so an `nsec` pasted from a
/// wallet is refused rather than silently used.
fn parse_test_key(secret: &str) -> Result<Keys, String> {
    let secret = secret.trim();
    if secret.len() != 64 || hex::decode(secret).is_err() {
        return Err("--test-key must be a 64-character hex secret of a throwaway key".into());
    }
    Keys::parse(secret).map_err(|_| "--test-key is not a valid secret key".to_string())
}

fn build(args: &Args) -> Result<(Vec<String>, ProbeConfig), String> {
    let mut relays = args.relays.clone();
    if args.default_sets {
        relays.extend(probe::default_relay_sets());
    }
    let relays = probe::dedup_relays(relays)?;
    if relays.is_empty() {
        return Err("no relays given (use --relay or --default-sets)".into());
    }
    let mut config = ProbeConfig::new(Duration::from_millis(
        args.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
    ));
    if let Some(kinds) = &args.kinds {
        config.kinds = kinds.clone();
    }
    if let Some(author) = &args.author {
        config.author =
            Some(PublicKey::parse(author).map_err(|_| format!("invalid --author: {author}"))?);
    }
    config.coordinates = args
        .coordinates
        .iter()
        .map(|c| Coordinate::parse(c.as_str()))
        .collect::<Result<_, _>>()?;
    config.monitor_relays = probe::dedup_relays(&args.monitor_relays)?;
    if args.test_key.is_some() && !args.publish {
        return Err("--test-key requires --publish".into());
    }
    if args.publish {
        config.publish = Some(match &args.test_key {
            Some(secret) => parse_test_key(secret)?,
            None => Keys::generate(),
        });
    }
    Ok((relays, config))
}

fn write_file(path: &Path, contents: &str) -> Result<(), String> {
    std::fs::write(path, contents).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("error: {error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let (relays, config) = match build(&args) {
        Ok(built) => built,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    if let Some(keys) = &config.publish {
        let pubkey = keys.public_key();
        eprintln!(
            "publication test enabled; throwaway test key: {}",
            pubkey.to_bech32().unwrap_or_else(|_| pubkey.to_hex())
        );
    }
    let report = match probe::probe_all(&relays, &config).await {
        Ok(report) => report,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let markdown = render_markdown(&report);
    let mut result = Ok(());
    if let Some(path) = &args.json {
        result = report
            .to_json()
            .map_err(|e| e.to_string())
            .and_then(|json| write_file(path, &json));
    }
    if let (Ok(()), Some(path)) = (&result, &args.markdown) {
        result = write_file(path, &markdown);
    }
    if args.json.is_none() && args.markdown.is_none() {
        print!("{markdown}");
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<Args, String> {
        parse_args(list.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn parses_flags() {
        let parsed = args(&[
            "--relay",
            "wss://a.example",
            "--relay=wss://b.example/",
            "--kinds",
            "30402, 1035,30402",
            "--timeout-ms",
            "500",
            "--publish",
        ]);
        let Ok(parsed) = parsed else {
            panic!("should parse");
        };
        assert_eq!(parsed.relays.len(), 2);
        assert_eq!(parsed.kinds, Some(vec![30402, 1035]));
        assert_eq!(parsed.timeout_ms, Some(500));
        assert!(parsed.publish);
        let Ok((relays, config)) = build(&parsed) else {
            panic!("should build");
        };
        assert_eq!(relays, vec!["wss://a.example", "wss://b.example"]);
        assert!(config.publish.is_some());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(args(&["--relay"]).is_err());
        assert!(args(&["--bogus"]).is_err());
        assert!(args(&["--kinds", "x"]).is_err());
        assert!(args(&["--timeout-ms", "0"]).is_err());
        assert!(parse_test_key("nsec1abc").is_err());
        let no_relays = args(&[]).map(|a| build(&a).is_err());
        assert_eq!(no_relays, Ok(true));
        let key_without_publish =
            args(&["--relay", "wss://a.example", "--test-key", "00"]).map(|a| build(&a).is_err());
        assert_eq!(key_without_publish, Ok(true));
    }

    #[test]
    fn default_sets_flag_adds_relays() {
        let Ok(parsed) = args(&["--default-sets"]) else {
            panic!("should parse");
        };
        let Ok((relays, _)) = build(&parsed) else {
            panic!("should build");
        };
        assert_eq!(relays.len(), 7);
    }
}

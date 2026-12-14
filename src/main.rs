//! Command line front end for the Keccak selector helpers.

mod keccak;
mod selector;

use std::env;
use std::process::ExitCode;

const USAGE: &str = "usage: selector <signature> [--raw] [--json] [--no-prefix]\n\nexample: selector 'transfer(address,uint256)'";

#[derive(Debug)]
struct Options {
    signature: String,
    raw: bool,
    json: bool,
    no_prefix: bool,
}

#[derive(Debug)]
enum RunError {
    Usage(String),
    Failure(String),
}

fn parse_args(args: &[String]) -> Result<Options, RunError> {
    let mut signature: Option<String> = None;
    let mut raw = false;
    let mut json = false;
    let mut no_prefix = false;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Err(RunError::Usage(USAGE.to_string())),
            "--raw" => raw = true,
            "--json" => json = true,
            "--no-prefix" => no_prefix = true,
            flag if flag.starts_with('-') => {
                return Err(RunError::Failure(format!("unknown flag {flag}")));
            }
            value => {
                if signature.is_some() {
                    return Err(RunError::Failure("expected a single signature".to_string()));
                }
                signature = Some(value.to_string());
            }
        }
    }

    let signature = signature.ok_or_else(|| RunError::Failure("missing signature".to_string()))?;
    Ok(Options {
        signature,
        raw,
        json,
        no_prefix,
    })
}

fn run(args: &[String]) -> Result<(), RunError> {
    let options = parse_args(args)?;
    let canonical = selector::parse_signature(&options.signature)
        .map_err(|err| RunError::Failure(err.to_string()))?;
    let digest = keccak::keccak256(canonical.as_bytes());
    let prefixed = selector::to_hex(&digest[..4]);
    let selector_out = if options.no_prefix {
        prefixed.trim_start_matches("0x").to_string()
    } else {
        prefixed
    };

    if options.json {
        let mut line = format!("{{\"signature\":\"{canonical}\",\"selector\":\"{selector_out}\"");
        if options.raw {
            line.push_str(&format!(",\"hash\":\"{}\"", selector::to_hex(&digest)));
        }
        line.push('}');
        println!("{line}");
        return Ok(());
    }

    println!("{selector_out}");
    if options.raw {
        println!("{}", selector::to_hex(&digest));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(RunError::Usage(text)) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(RunError::Failure(text)) => {
            eprintln!("error: {text}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn parses_signature_with_flags() {
        let options = parse_args(&args(&["transfer(address,uint256)", "--json"])).unwrap();
        assert_eq!(options.signature, "transfer(address,uint256)");
        assert!(options.json);
        assert!(!options.raw);
        assert!(!options.no_prefix);
    }

    #[test]
    fn parses_no_prefix_flag() {
        let options = parse_args(&args(&["totalSupply()", "--no-prefix"])).unwrap();
        assert!(options.no_prefix);
    }

    #[test]
    fn rejects_unknown_flag() {
        assert!(matches!(
            parse_args(&args(&["--nope"])),
            Err(RunError::Failure(_))
        ));
    }

    #[test]
    fn rejects_two_signatures() {
        assert!(parse_args(&args(&["a()", "b()"])).is_err());
    }

    #[test]
    fn rejects_missing_signature() {
        assert!(matches!(
            parse_args(&args(&["--raw"])),
            Err(RunError::Failure(_))
        ));
    }

    #[test]
    fn help_returns_usage() {
        assert!(matches!(
            parse_args(&args(&["--help"])),
            Err(RunError::Usage(_))
        ));
    }
}

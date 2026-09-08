//! Command line front end for the Keccak selector helpers.

mod keccak;
mod selector;

use std::env;
use std::process::ExitCode;

const USAGE: &str = "usage: selector <signature> [--raw] [--json]\n\nexample: selector 'transfer(address,uint256)'";

#[derive(Debug)]
struct Options {
    signature: String,
    raw: bool,
    json: bool,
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

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Err(RunError::Usage(USAGE.to_string())),
            "--raw" => raw = true,
            "--json" => json = true,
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
    Ok(Options { signature, raw, json })
}

fn run(args: &[String]) -> Result<(), RunError> {
    let options = parse_args(args)?;
    let canonical = selector::parse_signature(&options.signature)
        .map_err(|err| RunError::Failure(err.to_string()))?;
    let digest = keccak::keccak256(canonical.as_bytes());
    let selector_hex = selector::to_hex(&digest[..4]);

    if options.json {
        let mut line = format!("{{\"signature\":\"{canonical}\",\"selector\":\"{selector_hex}\"");
        if options.raw {
            line.push_str(&format!(",\"hash\":\"{}\"", selector::to_hex(&digest)));
        }
        line.push('}');
        println!("{line}");
        return Ok(());
    }

    println!("{selector_hex}");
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

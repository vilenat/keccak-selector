//! Function signature normalisation and 4-byte selector derivation.

use crate::keccak::keccak256;

/// Reasons a signature can be rejected before hashing.
#[derive(Debug, PartialEq, Eq)]
pub enum SelectorError {
    Empty,
    MissingName,
    MissingParens,
    EmptyParameter,
    BadCharacter(char),
}

impl std::fmt::Display for SelectorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SelectorError::Empty => write!(formatter, "signature is empty"),
            SelectorError::MissingName => write!(formatter, "signature has no function name"),
            SelectorError::MissingParens => {
                write!(formatter, "signature must look like name(type,...)")
            }
            SelectorError::EmptyParameter => write!(formatter, "signature has an empty parameter"),
            SelectorError::BadCharacter(ch) => write!(formatter, "unexpected character {ch:?}"),
        }
    }
}

fn is_name_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

fn is_type_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '[' || ch == ']'
}

/// Returns the canonical form of `raw`: trimmed name, no spaces around parameters
/// and comma separated types.
pub fn parse_signature(raw: &str) -> Result<String, SelectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SelectorError::Empty);
    }

    let open = trimmed.find('(').ok_or(SelectorError::MissingParens)?;
    let close = trimmed.rfind(')').ok_or(SelectorError::MissingParens)?;
    if close < open || !trimmed[close + 1..].trim().is_empty() {
        return Err(SelectorError::MissingParens);
    }

    let name = trimmed[..open].trim();
    if name.is_empty() {
        return Err(SelectorError::MissingName);
    }
    if let Some(ch) = name.chars().find(|ch| !is_name_char(*ch)) {
        return Err(SelectorError::BadCharacter(ch));
    }

    let inner = &trimmed[open + 1..close];
    let mut params: Vec<&str> = Vec::new();
    if !inner.trim().is_empty() {
        for part in inner.split(',') {
            let param = part.trim();
            if param.is_empty() {
                return Err(SelectorError::EmptyParameter);
            }
            if let Some(ch) = param.chars().find(|ch| !is_type_char(*ch)) {
                return Err(SelectorError::BadCharacter(ch));
            }
            params.push(param);
        }
    }

    Ok(format!("{}({})", name, params.join(",")))
}

/// Lowercase hex encoding with a `0x` prefix.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Computes the 4-byte selector of an already canonical signature.
pub fn selector_from_canonical(canonical: &str) -> [u8; 4] {
    let digest = keccak256(canonical.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Normalises `raw` and returns its selector as `0x` prefixed hex.
#[allow(dead_code)]
pub fn selector_hex(raw: &str) -> Result<String, SelectorError> {
    let canonical = parse_signature(raw)?;
    Ok(to_hex(&selector_from_canonical(&canonical)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_whitespace() {
        assert_eq!(
            parse_signature(" transfer( address , uint256 ) ").unwrap(),
            "transfer(address,uint256)"
        );
    }

    #[test]
    fn keeps_empty_parameter_list() {
        assert_eq!(parse_signature("totalSupply()").unwrap(), "totalSupply()");
    }

    #[test]
    fn rejects_empty_parameter() {
        assert_eq!(
            parse_signature("transfer(address,)"),
            Err(SelectorError::EmptyParameter)
        );
    }

    #[test]
    fn rejects_missing_parens() {
        assert_eq!(parse_signature("transfer"), Err(SelectorError::MissingParens));
    }

    #[test]
    fn matches_known_selectors() {
        assert_eq!(
            selector_hex("transfer(address,uint256)").unwrap(),
            "0xa9059cbb"
        );
        assert_eq!(selector_hex("balanceOf(address)").unwrap(), "0x70a08231");
        assert_eq!(
            selector_hex("approve(address,uint256)").unwrap(),
            "0x095ea7b3"
        );
    }

    #[test]
    fn handles_array_parameters() {
        let canonical = parse_signature("batch(uint256[],bytes32)").unwrap();
        assert_eq!(canonical, "batch(uint256[],bytes32)");
        assert_eq!(selector_from_canonical(&canonical).len(), 4);
    }
}

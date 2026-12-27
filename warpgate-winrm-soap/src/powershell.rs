//! Readable form of `powershell -EncodedCommand <base64>` command lines.

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A PowerShell script recovered from `-EncodedCommand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPowerShell {
    /// The program as written, directory and `.exe` stripped (`powershell`, `pwsh`).
    pub program: String,
    /// The decoded script (base64 of UTF-16LE).
    pub script: String,
    /// The input or the output was cut by a limit, so `script` is a prefix.
    pub truncated: bool,
}

/// Splits on whitespace, honouring double quotes (quotes are removed). Not a full `CommandLineToArgvW`.
fn tokenize(s: &str, out: &mut Vec<String>, max_tokens: usize) {
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has && out.len() < max_tokens {
                    out.push(std::mem::take(&mut cur));
                }
                cur.clear();
                has = false;
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has && out.len() < max_tokens {
        out.push(cur);
    }
}

fn program_name(token: &str) -> String {
    let base = token.rsplit(['\\', '/']).next().unwrap_or(token);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

/// Is `flag` (`-enc`, `/EncodedCommand`, ...) an abbreviation of `-EncodedCommand`? PowerShell
/// accepts any prefix.
fn is_encoded_flag(flag: &str) -> bool {
    let Some(rest) = flag.strip_prefix(['-', '/']) else {
        return false;
    };
    let lower = rest.to_ascii_lowercase();
    !lower.is_empty() && "encodedcommand".starts_with(&lower)
}

/// Looks for `powershell|pwsh [options] -EncodedCommand <b64>` in a WinRS command and its
/// arguments, optionally wrapped in `cmd /c`. `input_truncated` says the command line was cut at
/// the limit; the base64 is then decoded as far as it goes. The result is at most `max_len` bytes.
pub fn decode_powershell_command(
    command: &str,
    arguments: &[String],
    input_truncated: bool,
    max_len: usize,
) -> Option<DecodedPowerShell> {
    let mut tokens = Vec::new();
    tokenize(command, &mut tokens, 256);
    for a in arguments {
        tokenize(a, &mut tokens, 256);
    }
    let mut it = tokens.iter().peekable();
    let mut program = program_name(it.next()?);
    if program == "cmd" {
        // cmd /c powershell ...
        while it
            .peek()
            .is_some_and(|t| t.starts_with('/') && t.len() <= 2)
        {
            let flag = it.next()?;
            if flag.eq_ignore_ascii_case("/c") || flag.eq_ignore_ascii_case("/k") {
                break;
            }
        }
        program = program_name(it.next()?);
    }
    if !matches!(program.as_str(), "powershell" | "pwsh") {
        return None;
    }
    while let Some(tok) = it.next() {
        if !is_encoded_flag(tok) {
            continue;
        }
        let b64: String = it.next()?.chars().filter(|c| !c.is_whitespace()).collect();
        let mut b64 = b64.as_str();
        if input_truncated {
            // Drop a partial final quantum so that the prefix still decodes.
            let keep = b64.len() - b64.len() % 4;
            b64 = b64.get(..keep).unwrap_or_default();
        }
        let bytes = LENIENT.decode(b64).ok()?;
        let units = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c));
        let mut script = String::new();
        let mut truncated = input_truncated;
        for ch in char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')) {
            if script.len() + ch.len_utf8() > max_len {
                truncated = true;
                break;
            }
            script.push(ch);
        }
        if script.starts_with('\u{FEFF}') {
            script.remove(0);
        }
        return Some(DecodedPowerShell {
            program,
            script,
            truncated,
        });
    }
    None
}

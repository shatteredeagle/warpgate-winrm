//! What of a command's text reaches the audit log.
//!
//! The decoded text of a PowerShell command (and the command line of a cmd
//! one) is useful in an audit trail and often holds secrets: scripts that
//! build credentials, tokens in headers, passwords in connection strings.
//! `winrm.audit.command_text` picks `redacted` (default: obvious secret
//! shapes are replaced), `full` or `off` (only the length and hash).
//!
//! Redaction is pattern based. It catches what the patterns below describe and
//! nothing else: a secret held in a variable, split over several statements,
//! encoded, or typed at a prompt is not recognised. It is a safety net for
//! the common mistakes, not a promise that the log is free of secrets. The
//! exchange recording keeps the traffic itself either way.

use std::sync::LazyLock;

use regex::Regex;
use warpgate_db_entities::Parameters::WinRmCommandText;

/// The placeholder that stands for a removed secret.
pub const REDACTED: &str = "[redacted]";
/// What is logged in place of the text when it is switched off.
pub const TEXT_OFF: &str = "[command text not logged]";

/// A single-quoted string: a quote inside it is doubled.
const SINGLE_QUOTED: &str = r"'(?:[^']|'')*'?";
/// A double-quoted string: a quote inside it is doubled (`"a""b"`) or follows a backtick.
const DOUBLE_QUOTED: &str = r#""(?:""|[^"`]|`.)*"?"#;
/// A quoted PowerShell/shell string (either quote, doubled quotes inside) or a bare word.
const VALUE: &str = r#"'(?:[^']|'')*'?|"(?:""|[^"`]|`.)*"?|[^\s;,|&)(]+"#;

struct Rule {
    regex: Regex,
    replacement: String,
}

fn rule(pattern: &str, replacement: &str) -> (String, String) {
    (pattern.to_owned(), replacement.to_owned())
}

/// A pattern for every prefix of `word` that is at least one letter long (`e(?:n(?:c)?)?`):
/// PowerShell takes any prefix of a parameter name that is not ambiguous.
fn prefixes_of(word: &str) -> String {
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut pattern = String::from(first);
    let mut closing = 0;
    for c in chars {
        pattern.push_str("(?:");
        pattern.push(c);
        closing += 1;
    }
    pattern.push_str(&")?".repeat(closing));
    pattern
}

/// A pattern for `word` cut to any length from `min` letters on (`pass(?:w(?:o(?:r(?:d)?)?)?)?`
/// for `password` from 4): a shorter prefix is ambiguous between parameters, so PowerShell
/// does not take it and neither does this.
fn prefixes_from(word: &str, min: usize) -> String {
    let head: String = word.chars().take(min).collect();
    let mut pattern = head;
    let mut closing = 0;
    for c in word.chars().skip(min) {
        pattern.push_str("(?:");
        pattern.push(c);
        closing += 1;
    }
    pattern.push_str(&")?".repeat(closing));
    pattern
}

fn definitions() -> Vec<(String, String)> {
    let encoded = format!(
        "(?:{}|ec|{}|ea)",
        prefixes_of("encodedcommand"),
        prefixes_of("encodedarguments")
    );
    let password = prefixes_from("password", 4);
    let credential = prefixes_from("credential", 4);
    vec![
        // Bearer xxxxxxxx, Basic xxxxxxxx
        rule(
            r"(?i)\b(bearer|basic)(\s+)[a-z0-9._~+/=-]{8,}",
            &format!("${{1}}${{2}}{REDACTED}"),
        ),
        // 'secret' | ConvertTo-SecureString ...
        rule(
            &format!(r"(?i)({VALUE})(\s*\|\s*ConvertTo-SecureString\b)"),
            &format!("'{REDACTED}'$2"),
        ),
        // ConvertTo-SecureString [-String] 'secret' ...
        rule(
            &format!(r"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)({VALUE})"),
            &format!("${{1}}'{REDACTED}'"),
        ),
        // -Password 'x', -Pwd x, -Secret ..., -Token ..., -ApiKey ..., -AccessKey ...
        rule(
            &format!(
                r"(?i)(-(?:{password}|passwd|pwd|passphrase|secret|clientsecret|token|apikey|accesskey|secretkey|privatekey|sas|sastoken|connectionstring)\b(?:\s*[:=]\s*|\s+))({VALUE})"
            ),
            &format!("${{1}}'{REDACTED}'"),
        ),
        // powershell -EncodedCommand <base64 of the script>: the blob holds the script and what
        // it keeps secret, so it follows the policy that the decoded text follows
        rule(
            &format!(r#"(?i)(\s[-/]{encoded}(?:\s*[:=]\s*|\s+)["']?)[A-Za-z0-9+/=]{{24,}}"#),
            &format!("${{1}}{REDACTED}"),
        ),
        // -Credential 'literal' (a variable such as $cred is not a secret)
        rule(
            &format!(r"(?i)(-{credential}\b(?:\s*[:=]\s*|\s+))({SINGLE_QUOTED}|{DOUBLE_QUOTED})"),
            &format!("${{1}}'{REDACTED}'"),
        ),
        // name=value / name: value, where the name looks like a secret's:
        // password=..., $apiKey = '...', client_secret: ..., Authorization=...
        rule(
            &format!(
                r"(?i)(\b[a-z0-9_.-]*(?:password|passwd|pwd|passphrase|secret|token|apikey|api_key|accesskey|access_key|secretkey|secret_key|privatekey|private_key|sastoken|authorization|credential)[a-z0-9_.-]*\s*(?:=|:)\s*)({VALUE})"
            ),
            &format!("${{1}}'{REDACTED}'"),
        ),
        // cmdkey /add:host /user:u /pass:secret
        rule(
            &format!(r"(?i)(\s/pass:)({VALUE})"),
            &format!("${{1}}'{REDACTED}'"),
        ),
        // scheme://user:secret@host
        rule(
            r#"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@'"]+:)([^\s@/'"]+)(@)"#,
            &format!("${{1}}{REDACTED}${{3}}"),
        ),
        // curl -u user:secret, curl --user user:secret
        rule(
            r#"(?i)(\bcurl(?:\.exe)?(?:\s[^\n|;&]*?)?\s(?:-u|--user)(?:\s+|=)["']?[^\s:'"]+:)([^\s'"]+)"#,
            &format!("${{1}}{REDACTED}"),
        ),
        // well-known token shapes: JWT, AWS access key id, GitHub, Slack
        rule(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
            REDACTED,
        ),
        rule(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", REDACTED),
        rule(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", REDACTED),
        rule(r"\bxox[abprs]-[A-Za-z0-9-]{10,}", REDACTED),
        // cmd: net use \\host password /user:name, net user name password
        rule(
            r"(?i)(\bnet(?:\.exe)?\s+use\s+\S+\s+)(\S+)(\s+/user:)",
            &format!("${{1}}{REDACTED}${{3}}"),
        ),
        rule(
            r"(?i)(\bnet(?:\.exe)?\s+user\s+\S+\s+)([^\s/]+)",
            &format!("${{1}}{REDACTED}"),
        ),
    ]
}

/// A pattern that fails to compile is skipped (the tests check that none is).
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    definitions()
        .into_iter()
        .filter_map(|(pattern, replacement)| {
            Regex::new(&pattern)
                .ok()
                .map(|regex| Rule { regex, replacement })
        })
        .collect()
});

/// `text` with the secrets the patterns recognise replaced by `[redacted]`.
pub fn redact(text: &str) -> String {
    let mut out = text.to_owned();
    for rule in RULES.iter() {
        out = rule
            .regex
            .replace_all(&out, rule.replacement.as_str())
            .into_owned();
    }
    out
}

/// The text to log for `text` under `policy`.
pub fn present(policy: WinRmCommandText, text: &str) -> String {
    match policy {
        WinRmCommandText::Full => text.to_owned(),
        WinRmCommandText::Redacted => redact(text),
        WinRmCommandText::Off => TEXT_OFF.to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn gone(text: &str, secret: &str) {
        let out = redact(text);
        assert!(!out.contains(secret), "{secret:?} survived in {out:?}");
        assert!(out.contains(REDACTED), "nothing redacted in {out:?}");
    }

    #[test]
    fn every_rule_compiles() {
        // a pattern that failed to build would silently match nothing
        assert_eq!(RULES.len(), definitions().len());
    }

    #[test]
    fn secure_strings_are_redacted() {
        gone(
            "$p = ConvertTo-SecureString 'P@ssw0rd!' -AsPlainText -Force",
            "P@ssw0rd",
        );
        gone(
            r#"ConvertTo-SecureString -String "hunter2 and more" -AsPlainText -Force"#,
            "hunter2",
        );
        gone(
            "'Sup3rSecret' | ConvertTo-SecureString -AsPlainText -Force",
            "Sup3rSecret",
        );
        gone(
            "ConvertTo-SecureString Plain123 -AsPlainText -Force",
            "Plain123",
        );
    }

    #[test]
    fn password_and_credential_arguments_are_redacted() {
        gone("Invoke-Foo -Password 'abc123XYZ' -Name x", "abc123XYZ");
        gone("Invoke-Foo -Pwd:abc123XYZ", "abc123XYZ");
        gone(
            r#"Connect-Thing -Token "tok-0123456789" -Verbose"#,
            "tok-0123456789",
        );
        gone("Get-X -ApiKey k_live_12345", "k_live_12345");
        gone("Get-X -Credential 'DOMAIN\\user'", "DOMAIN");
    }

    #[test]
    fn a_doubled_quote_does_not_end_the_secret() {
        gone(r#"Invoke-Foo -Password "ab""cd" -Name x"#, "cd");
        gone(r#"$password = "p""w0rd" ; Do-It"#, "w0rd");
        gone(r#"Get-X -Credential "a""bcd" -Verbose"#, "bcd");
        gone(r#"Invoke-Foo -Password "ab`"cd" -Name x"#, "cd");
        gone("Invoke-Foo -Password 'ab''cd' -Name x", "cd");
        let out = redact(r#"Invoke-Foo -Password "ab""cd" -Name x"#);
        assert!(out.ends_with("-Name x"), "{out}");
    }

    #[test]
    fn abbreviated_parameter_names_and_other_credential_shapes_are_redacted() {
        gone("Connect-Foo -Pass 'hunter22'", "hunter22");
        gone("Connect-Foo -Passw hunter22", "hunter22");
        gone("Connect-Foo -PassWord:hunter22", "hunter22");
        gone("Get-X -Cred 'DOMAIN\\user'", "DOMAIN");
        gone("cmdkey /add:h /user:u /pass:s3cret", "s3cret");
        gone("curl -u bob:hunter22 https://h/x", "hunter22");
        gone("curl.exe --user bob:hunter22 https://h/x", "hunter22");
        gone("git clone https://bob:hunter22@h/x.git", "hunter22");
        // names that are not that parameter are left alone
        for text in [
            "Get-Process -Pa x",
            "Get-Process | Out-Host -PassThru",
            "Invoke-X -Cre $c",
            "ssh -u root host",
            "Get-Item https://h/x:8080/y",
            "cmdkey /list",
        ] {
            assert_eq!(redact(text), text, "changed: {text}");
        }
    }

    #[test]
    fn credential_variables_are_left_alone() {
        let out = redact("Invoke-Command -Credential $cred -ScriptBlock { 1 }");
        assert!(out.contains("$cred"), "{out}");
    }

    #[test]
    fn key_value_secrets_are_redacted() {
        gone(
            "Server=db;User Id=sa;Password=Tr0ub4dor;Encrypt=true",
            "Tr0ub4dor",
        );
        gone("$apiKey = 'abcdef0123456789'", "abcdef0123456789");
        gone("$env:CLIENT_SECRET = \"s3cr3t-value\"", "s3cr3t-value");
        gone(
            "curl -H 'Authorization: Bearer abcdefghij.klmnop' x",
            "abcdefghij",
        );
        gone("password: hunter22", "hunter22");
    }

    #[test]
    fn token_shapes_are_redacted() {
        gone(
            "x eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456 y",
            "eyJhbGci",
        );
        gone("key AKIAIOSFODNN7EXAMPLE end", "AKIAIOSFODNN7EXAMPLE");
        gone(
            "token ghp_0123456789abcdefghijklmnopqrstuvwxyz12 end",
            "ghp_0123456789",
        );
    }

    #[test]
    fn only_the_encoded_command_parameter_hides_a_blob() {
        let blob = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA";
        for flag in [
            "-e",
            "-ec",
            "-enc",
            "-EncodedCommand",
            "/encodedcomm",
            "-ea",
        ] {
            gone(&format!("powershell {flag} {blob}"), blob);
        }
        // a path or a value that happens to be long and base64-shaped is not a secret
        for text in [
            "Get-ChildItem -Exclude C:/very/long/forward/slash/path/names",
            "Out-File -Encoding Utf8NoBomAbcdefghijklmnopqrstuvwxyz",
            "powershell -ExecutionPolicy Bypass -File C:/scripts/a/very/long/path.ps1",
        ] {
            assert_eq!(redact(text), text, "changed: {text}");
        }
    }

    #[test]
    fn cmd_passwords_are_redacted() {
        gone(r"net use \\srv\share Pa55word /user:bob", "Pa55word");
        gone("net user bob Pa55word /add", "Pa55word");
    }

    #[test]
    fn ordinary_commands_are_untouched() {
        for text in [
            "Get-Process | Where-Object { $_.CPU -gt 10 } | Sort-Object CPU",
            "Get-ChildItem C:\\Windows -Recurse -Filter *.log",
            "hostname",
            "ipconfig /all",
            "Write-Output 'the token ring and the key lime pie'",
            "Get-Service -Name Spooler",
            "net user",
        ] {
            assert_eq!(redact(text), text, "changed: {text}");
        }
    }

    #[test]
    fn the_policies() {
        let text = "x -Password 'abc12345'";
        assert_eq!(present(WinRmCommandText::Full, text), text);
        assert!(!present(WinRmCommandText::Redacted, text).contains("abc12345"));
        assert_eq!(present(WinRmCommandText::Off, text), TEXT_OFF);
    }
}

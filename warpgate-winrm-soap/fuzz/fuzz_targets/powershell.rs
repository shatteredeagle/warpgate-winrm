#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_soap::decode_powershell_command;

// Command line and arguments of a `rsp:Command`, split on NUL bytes.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\0');
    let command = parts.next().unwrap_or_default();
    let arguments: Vec<String> = parts.map(str::to_owned).collect();
    for (truncated, max) in [(false, 16 * 1024), (true, 7), (false, 0)] {
        if let Some(decoded) = decode_powershell_command(command, &arguments, truncated, max) {
            assert!(decoded.script.len() <= max);
        }
    }
});

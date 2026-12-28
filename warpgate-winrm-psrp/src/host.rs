//! Host calls and responses (MS-PSRP 2.2.2.15 to 2.2.2.18): the server asks the client's host to
//! print text, read a line or prompt; in an interactive session this is what the user sees.

use crate::clixml::Value;

/// Name of a `RemoteHostMethodId` (MS-PSRP 2.2.3.17).
pub const fn method_name(id: i64) -> Option<&'static str> {
    Some(match id {
        1 => "GetName",
        2 => "GetVersion",
        3 => "GetInstanceId",
        4 => "GetCurrentCulture",
        5 => "GetCurrentUICulture",
        6 => "SetShouldExit",
        7 => "EnterNestedPrompt",
        8 => "ExitNestedPrompt",
        9 => "NotifyBeginApplication",
        10 => "NotifyEndApplication",
        11 => "ReadLine",
        12 => "ReadLineAsSecureString",
        13 => "Write1",
        14 => "Write2",
        15 => "WriteLine1",
        16 => "WriteLine2",
        17 => "WriteLine3",
        18 => "WriteErrorLine",
        19 => "WriteDebugLine",
        20 => "WriteProgress",
        21 => "WriteVerboseLine",
        22 => "WriteWarningLine",
        23 => "Prompt",
        24 => "PromptForCredential1",
        25 => "PromptForCredential2",
        26 => "PromptForChoice",
        27 => "GetForegroundColor",
        28 => "SetForegroundColor",
        29 => "GetBackgroundColor",
        30 => "SetBackgroundColor",
        31 => "GetCursorPosition",
        32 => "SetCursorPosition",
        33 => "GetWindowPosition",
        34 => "SetWindowPosition",
        35 => "GetCursorSize",
        36 => "SetCursorSize",
        37 => "GetBufferSize",
        38 => "SetBufferSize",
        39 => "GetWindowSize",
        40 => "SetWindowSize",
        41 => "GetWindowTitle",
        42 => "SetWindowTitle",
        43 => "GetMaxWindowSize",
        44 => "GetMaxPhysicalWindowSize",
        45 => "GetKeyAvailable",
        46 => "ReadKey",
        47 => "FlushInputBuffer",
        48 => "SetBufferContents1",
        49 => "SetBufferContents2",
        50 => "GetBufferContents",
        51 => "ScrollBufferContents",
        _ => return None,
    })
}

/// A host call sent by the server.
#[derive(Clone, Debug, PartialEq)]
pub struct HostCall {
    /// Call id; the response carries the same id. Negative ids (-100) mean no response is expected.
    pub call_id: i64,
    pub method_id: i64,
    pub method: String,
    pub args: Vec<Value>,
}

/// The client's answer to a host call.
#[derive(Clone, Debug, PartialEq)]
pub struct HostResponse {
    pub call_id: i64,
    pub method_id: i64,
    pub method: String,
    /// Return value (`mr`), if the method returns one.
    pub result: Option<Value>,
    /// Exception (`me`), if the host call failed.
    pub error: Option<Value>,
}

fn method_of(root: &Value) -> Option<(i64, String)> {
    let mi = root.get("mi")?;
    let id = mi
        .as_i64()
        .or_else(|| mi.as_obj()?.value.as_deref()?.as_i64())?;
    let name = mi
        .as_obj()
        .and_then(|o| o.to_string.clone())
        .or_else(|| method_name(id).map(str::to_owned))
        .unwrap_or_else(|| format!("Method{id}"));
    Some((id, name))
}

impl HostCall {
    pub fn from_value(v: &Value) -> Option<Self> {
        let (method_id, method) = method_of(v)?;
        Some(Self {
            call_id: v.get("ci")?.as_i64()?,
            method_id,
            method,
            args: v.get("mp").map_or_default(|m| m.items().to_vec()),
        })
    }

    /// The server expects an answer.
    pub const fn expects_response(&self) -> bool {
        self.call_id >= 0
    }
}

impl HostResponse {
    pub fn from_value(v: &Value) -> Option<Self> {
        let (method_id, method) = method_of(v)?;
        Some(Self {
            call_id: v.get("ci")?.as_i64()?,
            method_id,
            method,
            result: v.get("mr").cloned(),
            error: v.get("me").cloned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clixml::{Limits, parse};

    #[test]
    fn write_line_call() {
        let p = parse(
            br#"<Obj RefId="0"><MS><I64 N="ci">-100</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>X</T></TN><ToString>WriteLine2</ToString><I32>16</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T></TN><LST><S>hello host</S></LST></Obj></MS></Obj>"#,
            &Limits::default(),
        );
        let c = HostCall::from_value(&p.values[0]).unwrap();
        assert_eq!(c.call_id, -100);
        assert_eq!(c.method_id, 16);
        assert_eq!(c.method, "WriteLine2");
        assert_eq!(c.args[0].as_str(), Some("hello host"));
        assert!(!c.expects_response());
    }

    #[test]
    fn response() {
        let p = parse(
            br#"<Obj><MS><I64 N="ci">1</I64><Obj N="mi"><ToString>PromptForChoice</ToString><I32>26</I32></Obj><I32 N="mr">1</I32></MS></Obj>"#,
            &Limits::default(),
        );
        let r = HostResponse::from_value(&p.values[0]).unwrap();
        assert_eq!(r.method_id, 26);
        assert_eq!(r.result.unwrap().as_i64(), Some(1));
    }
}

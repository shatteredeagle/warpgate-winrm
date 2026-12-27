//! Typed view of the data of the PSRP messages that matter for audit and replay.

use crate::clixml::{Limits, Parsed, Value, parse};
use crate::host::{HostCall, HostResponse};
use crate::message::{Message, MessageType};
use crate::pipeline::PipelineRequest;
use crate::text::value_to_text;

const FIELD_CHARS: usize = 64 * 1024;

/// An error record, reduced to what a terminal shows.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ErrorInfo {
    /// The error text (`ToString` of the record, the message the user would see first).
    pub message: String,
    /// `PositionMessage` of the invocation: where in the script it happened.
    pub position: Option<String>,
    /// `ErrorCategory_Message`, e.g. `NotSpecified: (:) [Write-Error], WriteErrorException`.
    pub category: Option<String>,
    pub fully_qualified_error_id: Option<String>,
    /// The exception type, from the type names of the record.
    pub exception_type: Option<String>,
}

/// A progress record.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ProgressInfo {
    pub activity: String,
    pub status: String,
    /// `-1` when not set.
    pub percent: i64,
    pub current_operation: Option<String>,
    pub completed: bool,
}

/// Pipeline lifecycle (MS-PSRP 2.2.3.5 PSInvocationState).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineStateKind {
    NotStarted,
    Running,
    Stopping,
    Stopped,
    Completed,
    Failed,
    Disconnected,
    Other(i64),
}

impl PipelineStateKind {
    pub const fn from_code(c: i64) -> Self {
        match c {
            0 => Self::NotStarted,
            1 => Self::Running,
            2 => Self::Stopping,
            3 => Self::Stopped,
            4 => Self::Completed,
            5 => Self::Failed,
            6 => Self::Disconnected,
            o => Self::Other(o),
        }
    }

    pub const fn is_final(self) -> bool {
        matches!(self, Self::Stopped | Self::Completed | Self::Failed)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::NotStarted => "NotStarted",
            Self::Running => "Running",
            Self::Stopping => "Stopping",
            Self::Stopped => "Stopped",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Disconnected => "Disconnected",
            Self::Other(_) => "Other",
        }
    }
}

/// Which informational stream a record belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    Debug,
    Verbose,
    Warning,
    Information,
}

/// Decoded data of one message.
#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    SessionCapability {
        protocol_version: Option<String>,
        ps_version: Option<String>,
    },
    RunspacePoolState {
        state: i64,
        reason: Option<ErrorInfo>,
    },
    ApplicationPrivateData {
        ps_version: Option<String>,
    },
    CreatePipeline(PipelineRequest),
    /// The server runs `Get-Command` for it; read as the command it is (an interactive session
    /// asks for the commands the prompt needs this way).
    GetCommandMetadata(PipelineRequest),
    PipelineInput(Value),
    EndOfPipelineInput,
    PipelineOutput(Value),
    Error(ErrorInfo),
    PipelineState {
        state: PipelineStateKind,
        reason: Option<ErrorInfo>,
    },
    Record {
        kind: RecordKind,
        message: String,
    },
    Progress(ProgressInfo),
    HostCall(HostCall),
    HostResponse(HostResponse),
    /// A message type that needs no decoding (key exchange, runspace sizing, ...).
    Other,
    /// The data could not be understood; the message is still reported.
    Unparsed(String),
}

/// A decoded message with the facts needed to report it.
#[derive(Clone, Debug, PartialEq)]
pub struct Decoded {
    pub body: Body,
    /// The CLIXML was cut (message cap or parser limits).
    pub truncated: bool,
}

/// Decodes the data of `msg` according to its type. Never fails: problems become
/// [`Body::Unparsed`].
pub fn decode_body(msg: &Message, limits: &Limits) -> Decoded {
    use MessageType as T;
    let needs_parse = !matches!(
        msg.message_type,
        T::PublicKey
            | T::EncryptedSessionKey
            | T::PublicKeyRequest
            | T::EndOfPipelineInput
            | T::GetAvailableRunspaces
            | T::SetMaxRunspaces
            | T::SetMinRunspaces
            | T::ResetRunspaceState
    );
    if !needs_parse {
        return Decoded {
            body: if msg.message_type == T::EndOfPipelineInput {
                Body::EndOfPipelineInput
            } else {
                Body::Other
            },
            truncated: false,
        };
    }
    let parsed = parse(&msg.payload, limits);
    let truncated = msg.truncated || parsed.truncated;
    let body = body_from(msg.message_type, &parsed).unwrap_or_else(|| {
        let why = parsed
            .error
            .clone()
            .unwrap_or_else(|| "unexpected CLIXML structure".to_owned());
        match msg.message_type {
            T::SessionCapability
            | T::InitRunspacePool
            | T::RunspacePoolInitData
            | T::RunspaceAvailability
            | T::UserEvent
            | T::ConnectRunspacePool => Body::Other,
            _ => Body::Unparsed(why),
        }
    });
    Decoded { body, truncated }
}

fn body_from(t: MessageType, parsed: &Parsed) -> Option<Body> {
    use MessageType as T;
    let v = parsed.values.first()?;
    Some(match t {
        T::SessionCapability => Body::SessionCapability {
            protocol_version: prop_text(v, "protocolversion"),
            ps_version: prop_text(v, "PSVersion"),
        },
        T::RunspacePoolState => Body::RunspacePoolState {
            state: v.get("RunspaceState")?.as_i64()?,
            reason: v.get("ExceptionAsErrorRecord").and_then(error_info),
        },
        T::ApplicationPrivateData => Body::ApplicationPrivateData {
            ps_version: application_ps_version(v),
        },
        T::CreatePipeline => {
            let mut request = PipelineRequest::from_value(v)?;
            if parsed.error.is_some() || parsed.values.len() != 1 {
                // a reader that is strict about XML would not take the document, or would read
                // another one
                request
                    .undecodable
                    .get_or_insert("the pipeline is not one well-formed CLIXML document");
            }
            Body::CreatePipeline(request)
        }
        T::GetCommandMetadata => {
            let mut request = PipelineRequest::from_command_metadata(v)?;
            if parsed.error.is_some() || parsed.values.len() != 1 {
                request
                    .undecodable
                    .get_or_insert("the request is not one well-formed CLIXML document");
            }
            Body::GetCommandMetadata(request)
        }
        T::PipelineInput => Body::PipelineInput(v.clone()),
        T::PipelineOutput => Body::PipelineOutput(v.clone()),
        T::ErrorRecord => Body::Error(error_info(v)?),
        T::PipelineState => Body::PipelineState {
            state: PipelineStateKind::from_code(v.get("PipelineState")?.as_i64()?),
            reason: v.get("ExceptionAsErrorRecord").and_then(error_info),
        },
        T::DebugRecord => record(RecordKind::Debug, v),
        T::VerboseRecord => record(RecordKind::Verbose, v),
        T::WarningRecord => record(RecordKind::Warning, v),
        T::InformationRecord => record(RecordKind::Information, v),
        T::ProgressRecord => Body::Progress(progress_info(v)),
        T::PipelineHostCall | T::RunspacePoolHostCall => Body::HostCall(HostCall::from_value(v)?),
        T::PipelineHostResponse | T::RunspacePoolHostResponse => {
            Body::HostResponse(HostResponse::from_value(v)?)
        }
        _ => Body::Other,
    })
}

fn prop_text(v: &Value, name: &str) -> Option<String> {
    v.get(name).and_then(Value::as_str).map(str::to_owned)
}

fn application_ps_version(v: &Value) -> Option<String> {
    let table = v.get("ApplicationPrivateData")?.as_obj()?;
    let (_, vt) = table
        .dict
        .iter()
        .find(|(k, _)| k.as_str() == Some("PSVersionTable"))?;
    let (_, ver) = vt
        .as_obj()?
        .dict
        .iter()
        .find(|(k, _)| k.as_str() == Some("PSVersion"))?;
    ver.as_str().map(str::to_owned)
}

fn text_of(v: Option<&Value>) -> Option<String> {
    let v = v?;
    if v.is_null() {
        return None;
    }
    let (t, _) = value_to_text(v, FIELD_CHARS);
    Some(t)
}

/// Reduces an `ErrorRecord` (or an `ExceptionAsErrorRecord`) to its displayable parts.
pub fn error_info(v: &Value) -> Option<ErrorInfo> {
    let o = v.as_obj()?;
    let message = o
        .to_string
        .clone()
        .or_else(|| {
            o.get("Exception")
                .and_then(|e| e.get("Message"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let position = text_of(
        o.get("InvocationInfo")
            .and_then(|i| i.get("PositionMessage")),
    )
    .or_else(|| text_of(o.get("InvocationInfo_PositionMessage")))
    .filter(|s| !s.trim().is_empty());
    let category = text_of(o.get("ErrorCategory_Message")).filter(|s| !s.is_empty());
    let fqid = text_of(o.get("FullyQualifiedErrorId")).filter(|s| !s.is_empty());
    let exception_type = o
        .get("Exception")
        .and_then(Value::as_obj)
        .and_then(|e| e.type_names.first().cloned());
    Some(ErrorInfo {
        message,
        position,
        category,
        fully_qualified_error_id: fqid,
        exception_type,
    })
}

fn record(kind: RecordKind, v: &Value) -> Body {
    // Debug/verbose/warning records carry InformationalRecord_Message; information records carry
    // MessageData, which for Write-Host is a HostInformationMessage with a Message property.
    let msg = v
        .get("InformationalRecord_Message")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            let md = v.get("MessageData")?;
            md.get("Message")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| text_of(Some(md)))
        })
        .or_else(|| v.as_obj().and_then(|o| o.to_string.clone()))
        .unwrap_or_default();
    Body::Record { kind, message: msg }
}

fn progress_info(v: &Value) -> ProgressInfo {
    ProgressInfo {
        activity: prop_text(v, "Activity").unwrap_or_default(),
        status: prop_text(v, "StatusDescription").unwrap_or_default(),
        percent: v
            .get("PercentComplete")
            .and_then(Value::as_i64)
            .unwrap_or(-1),
        current_operation: text_of(v.get("CurrentOperation")).filter(|s| !s.is_empty()),
        completed: v
            .get("Type")
            .and_then(Value::as_obj)
            .and_then(|o| o.to_string.as_deref())
            == Some("Completed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragment::{
        FragmentDecoder, FragmentEvent, FragmentLimits, encode_fragment, encode_message,
    };

    fn decode(t: u32, xml: &str) -> Decoded {
        let m = encode_message(1, t, [0; 16], [0; 16], xml);
        let mut d = FragmentDecoder::new(FragmentLimits::default());
        let mut out = Vec::new();
        d.push(&encode_fragment(1, 0, true, true, &m), &mut out);
        let Some(FragmentEvent::Message { message, .. }) = out.pop() else {
            panic!("no message")
        };
        decode_body(&message, &Limits::default())
    }

    #[test]
    fn pipeline_state_failed_with_reason() {
        let d = decode(
            0x41006,
            r#"<Obj><MS><I32 N="PipelineState">5</I32><Obj N="ExceptionAsErrorRecord"><ToString>boom</ToString><MS><S N="FullyQualifiedErrorId">fq</S></MS></Obj></MS></Obj>"#,
        );
        let Body::PipelineState { state, reason } = d.body else {
            panic!()
        };
        assert_eq!(state, PipelineStateKind::Failed);
        assert_eq!(
            reason.unwrap().fully_qualified_error_id.as_deref(),
            Some("fq")
        );
    }

    #[test]
    fn warning_and_info_records() {
        let d = decode(
            0x41009,
            r#"<Obj><ToString>careful</ToString><MS><S N="InformationalRecord_Message">careful</S></MS></Obj>"#,
        );
        assert_eq!(
            d.body,
            Body::Record {
                kind: RecordKind::Warning,
                message: "careful".into()
            }
        );
        let d = decode(
            0x41011,
            r#"<Obj><MS><Obj N="MessageData"><ToString>hello host</ToString><Props><S N="Message">hello host</S></Props></Obj></MS></Obj>"#,
        );
        assert_eq!(
            d.body,
            Body::Record {
                kind: RecordKind::Information,
                message: "hello host".into()
            }
        );
    }

    #[test]
    fn unparsable_is_reported_not_fatal() {
        let d = decode(0x41004, "<<<<");
        assert!(matches!(d.body, Body::Unparsed(_)));
    }
}

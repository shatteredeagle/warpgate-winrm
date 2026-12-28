//! MS-PSRP message header and message type table (MS-PSRP 2.2.5).

use std::fmt;

/// A GUID as it appears in the PSRP message header: the .NET `Guid.ToByteArray()` layout (first
/// three fields little-endian). `Display` prints the usual upper-case hyphenated form that WS-Man
/// uses for `ShellId` and `CommandId`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub fn is_nil(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        let g = |i: usize| b.get(i).copied().unwrap_or(0);
        write!(
            f,
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            g(3),
            g(2),
            g(1),
            g(0),
            g(5),
            g(4),
            g(7),
            g(6),
            g(8),
            g(9),
            g(10),
            g(11),
            g(12),
            g(13),
            g(14),
            g(15)
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

/// Who a message is addressed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Client,
    Server,
    Other(u32),
}

impl From<u32> for Destination {
    fn from(v: u32) -> Self {
        match v {
            1 => Self::Client,
            2 => Self::Server,
            o => Self::Other(o),
        }
    }
}

macro_rules! message_types {
    ($( $name:ident = $val:expr, $label:expr; )*) => {
        /// PSRP message types (MS-PSRP 2.2.5.1 to 2.2.5.3).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum MessageType {
            $( $name, )*
            Unknown(u32),
        }

        impl From<u32> for MessageType {
            fn from(v: u32) -> Self {
                match v {
                    $( $val => Self::$name, )*
                    o => Self::Unknown(o),
                }
            }
        }

        impl MessageType {
            pub const fn code(self) -> u32 {
                match self {
                    $( Self::$name => $val, )*
                    Self::Unknown(o) => o,
                }
            }

            /// The MS-PSRP name, e.g. `CREATE_PIPELINE`.
            pub const fn label(self) -> &'static str {
                match self {
                    $( Self::$name => $label, )*
                    Self::Unknown(_) => "UNKNOWN",
                }
            }
        }
    };
}

message_types! {
    SessionCapability = 0x0001_0002, "SESSION_CAPABILITY";
    InitRunspacePool = 0x0001_0004, "INIT_RUNSPACEPOOL";
    PublicKey = 0x0001_0005, "PUBLIC_KEY";
    EncryptedSessionKey = 0x0001_0006, "ENCRYPTED_SESSION_KEY";
    PublicKeyRequest = 0x0001_0007, "PUBLIC_KEY_REQUEST";
    ConnectRunspacePool = 0x0001_0008, "CONNECT_RUNSPACEPOOL";
    RunspacePoolInitData = 0x0002_100B, "RUNSPACEPOOL_INIT_DATA";
    ResetRunspaceState = 0x0002_100C, "RESET_RUNSPACE_STATE";
    SetMaxRunspaces = 0x0002_1002, "SET_MAX_RUNSPACES";
    SetMinRunspaces = 0x0002_1003, "SET_MIN_RUNSPACES";
    RunspaceAvailability = 0x0002_1004, "RUNSPACE_AVAILABILITY";
    RunspacePoolState = 0x0002_1005, "RUNSPACEPOOL_STATE";
    CreatePipeline = 0x0002_1006, "CREATE_PIPELINE";
    GetAvailableRunspaces = 0x0002_1007, "GET_AVAILABLE_RUNSPACES";
    UserEvent = 0x0002_1008, "USER_EVENT";
    ApplicationPrivateData = 0x0002_1009, "APPLICATION_PRIVATE_DATA";
    GetCommandMetadata = 0x0002_100A, "GET_COMMAND_METADATA";
    RunspacePoolHostCall = 0x0002_1100, "RUNSPACEPOOL_HOST_CALL";
    RunspacePoolHostResponse = 0x0002_1101, "RUNSPACEPOOL_HOST_RESPONSE";
    PipelineInput = 0x0004_1002, "PIPELINE_INPUT";
    EndOfPipelineInput = 0x0004_1003, "END_OF_PIPELINE_INPUT";
    PipelineOutput = 0x0004_1004, "PIPELINE_OUTPUT";
    ErrorRecord = 0x0004_1005, "ERROR_RECORD";
    PipelineState = 0x0004_1006, "PIPELINE_STATE";
    DebugRecord = 0x0004_1007, "DEBUG_RECORD";
    VerboseRecord = 0x0004_1008, "VERBOSE_RECORD";
    WarningRecord = 0x0004_1009, "WARNING_RECORD";
    ProgressRecord = 0x0004_1010, "PROGRESS_RECORD";
    InformationRecord = 0x0004_1011, "INFORMATION_RECORD";
    PipelineHostCall = 0x0004_1100, "PIPELINE_HOST_CALL";
    PipelineHostResponse = 0x0004_1101, "PIPELINE_HOST_RESPONSE";
}

/// Size of the fixed message header: destination, type, RPID, PID.
pub const HEADER_LEN: usize = 40;

/// One reassembled PSRP message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub destination: Destination,
    #[allow(
        clippy::struct_field_names,
        reason = "the protocol calls the field this"
    )]
    pub message_type: MessageType,
    /// Runspace pool id (the WS-Man `ShellId`).
    pub rpid: Guid,
    /// Pipeline id (the WS-Man `CommandId`), nil for pool-level messages.
    pub pid: Guid,
    /// The message data (CLIXML), UTF-8 byte order mark removed. Cut at the configured message
    /// cap; see [`Message::truncated`].
    pub payload: Vec<u8>,
    /// Full length of the data in the wire message (after the 40 byte header), including bytes
    /// that were not kept.
    pub payload_len: u64,
    /// True when `payload` is shorter than `payload_len`.
    pub truncated: bool,
    /// SHA-256 over the complete data bytes (the whole `payload_len`, BOM included).
    pub payload_sha256: [u8; 32],
}

impl Message {
    /// Builds a message from the assembled bytes of one object. `head` holds at least the bytes
    /// the caller kept (header + data prefix); `total_len` is the full wire length of the message.
    pub(crate) fn from_parts(
        head: &[u8],
        total_len: u64,
        truncated: bool,
        sha256: [u8; 32],
    ) -> Option<Self> {
        let h = head.get(..HEADER_LEN)?;
        let u = |i: usize| -> Option<u32> {
            Some(u32::from_le_bytes([
                *h.get(i)?,
                *h.get(i + 1)?,
                *h.get(i + 2)?,
                *h.get(i + 3)?,
            ]))
        };
        let mut rpid = [0u8; 16];
        rpid.copy_from_slice(h.get(8..24)?);
        let mut pid = [0u8; 16];
        pid.copy_from_slice(h.get(24..40)?);
        let data = head.get(HEADER_LEN..)?;
        let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
        Some(Self {
            destination: Destination::from(u(0)?),
            message_type: MessageType::from(u(4)?),
            rpid: Guid(rpid),
            pid: Guid(pid),
            payload: data.to_vec(),
            payload_len: total_len.saturating_sub(HEADER_LEN as u64),
            truncated,
            payload_sha256: sha256,
        })
    }

    /// The payload as text (lossy UTF-8; PSRP data is UTF-8 CLIXML).
    pub fn payload_text(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_display_matches_dotnet_order() {
        let g = Guid([
            0x86, 0x7b, 0x22, 0x19, 0xec, 0x90, 0x8a, 0x44, 0x9d, 0xa0, 0x88, 0x96, 0xa7, 0x91,
            0x85, 0x52,
        ]);
        assert_eq!(g.to_string(), "19227B86-90EC-448A-9DA0-8896A7918552");
    }

    #[test]
    fn type_roundtrip() {
        for code in [0x10002u32, 0x21006, 0x41004, 0x41100, 0xdead_beef] {
            assert_eq!(MessageType::from(code).code(), code);
        }
        assert_eq!(MessageType::from(0x21006).label(), "CREATE_PIPELINE");
    }
}

//! ERROR and INFO ([MS-TDS] 2.2.7.10, 2.2.7.13).

use core::fmt;

use ironsql_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{read_b_varchar, read_us_varchar, write_b_varchar, write_us_varchar};
use crate::token::login::patch_len_u16;
use crate::token::token_type;

/// An error or informational message sent by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMessage {
    pub number: i32,
    pub state: u8,
    /// Severity: below 10 is informational, 20 and above is fatal for the connection.
    pub class: u8,
    pub message: String,
    pub server: String,
    pub procedure: String,
    pub line: u32,
}

impl ServerMessage {
    pub(crate) fn decode(src: &mut ReadCursor<'_>, wide: bool) -> DecodeResult<Self> {
        let len = usize::from(src.read_u16()?);
        let mut body = src.split(len)?;
        let number = body.read_i32()?;
        let state = body.read_u8()?;
        let class = body.read_u8()?;
        let message = read_us_varchar(&mut body)?;
        let server = read_b_varchar(&mut body)?;
        let procedure = read_b_varchar(&mut body)?;
        let line = if wide {
            body.read_u32()?
        } else {
            u32::from(body.read_u16()?)
        };
        Ok(Self {
            number,
            state,
            class,
            message,
            server,
            procedure,
            line,
        })
    }

    /// `true` when the message is an error severe enough to terminate the connection.
    /// Writes the message as an ERROR token, or an INFO token when `info` is set (TDS 7.2 and later layout).
    pub fn encode(&self, dst: &mut WriteBuf, info: bool) -> EncodeResult<()> {
        dst.write_u8(if info { token_type::INFO } else { token_type::ERROR });
        let start = dst.len();
        dst.write_u16(0);
        dst.write_i32(self.number);
        dst.write_u8(self.state);
        dst.write_u8(self.class);
        write_us_varchar(dst, &self.message, "ERROR")?;
        write_b_varchar(dst, &self.server, "ERROR")?;
        write_b_varchar(dst, &self.procedure, "ERROR")?;
        dst.write_u32(self.line);
        patch_len_u16(dst, start, "ERROR")
    }

    pub fn is_fatal(&self) -> bool {
        self.class >= 20
    }
}

impl fmt::Display for ServerMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Msg {}, Level {}, State {}", self.number, self.class, self.state)?;
        if !self.server.is_empty() {
            write!(f, ", Server {}", self.server)?;
        }
        if !self.procedure.is_empty() {
            write!(f, ", Procedure {}", self.procedure)?;
        }
        write!(f, ", Line {}: {}", self.line, self.message)
    }
}

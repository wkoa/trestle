//! Bounded newline-delimited async `stdio` and generic `AsyncBufRead`/`AsyncWrite`
//! transport for [`McpServer`].

use std::io;

use cordon_core::ExecutionContext;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::jsonrpc::{
    parse_jsonrpc_line, JsonRpcResponse, INVALID_REQUEST_ERROR_CODE, PARSE_ERROR_CODE,
};
use crate::server::McpServer;

/// Default maximum permitted byte length of a single newline-delimited JSON-RPC frame (256 KiB).
pub const MAX_STDIO_LINE_BYTES: usize = 256 * 1024;

impl McpServer {
    /// Serves newline-delimited JSON-RPC 2.0 requests over arbitrary async I/O streams
    /// using [`MAX_STDIO_LINE_BYTES`] as the line-size cap.
    ///
    /// Empty lines are ignored. Lines exceeding [`MAX_STDIO_LINE_BYTES`] receive a JSON-RPC
    /// `-32600` error response, invalid UTF-8 or malformed JSON receives `-32700`, valid JSON
    /// violating JSON-RPC 2.0 structure receives `-32600`, and valid notifications (absent `id`)
    /// produce no response.
    pub async fn serve_io<R, W>(
        &self,
        ctx: &ExecutionContext,
        reader: R,
        writer: W,
    ) -> io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.serve_io_with_limit(ctx, reader, writer, MAX_STDIO_LINE_BYTES)
            .await
    }

    /// Serves newline-delimited JSON-RPC 2.0 requests with an explicit `max_line_bytes` cap.
    pub async fn serve_io_with_limit<R, W>(
        &self,
        ctx: &ExecutionContext,
        mut reader: R,
        mut writer: W,
        max_line_bytes: usize,
    ) -> io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            match read_bounded_line(&mut reader, max_line_bytes).await? {
                LineFrame::Eof => return Ok(()),
                LineFrame::TooLarge => {
                    let resp = JsonRpcResponse::err(
                        Value::Null,
                        INVALID_REQUEST_ERROR_CODE,
                        "request exceeds maximum line size",
                        None,
                    );
                    write_json_line(&mut writer, &resp).await?;
                }
                LineFrame::Line(raw) => {
                    let text = match std::str::from_utf8(&raw) {
                        Ok(text) => text,
                        Err(err) => {
                            let resp = JsonRpcResponse::err(
                                Value::Null,
                                PARSE_ERROR_CODE,
                                format!("parse error: {err}"),
                                None,
                            );
                            write_json_line(&mut writer, &resp).await?;
                            continue;
                        }
                    };
                    let trimmed = text.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let req = match parse_jsonrpc_line(trimmed) {
                        Ok(req) => req,
                        Err(err_resp) => {
                            write_json_line(&mut writer, &err_resp).await?;
                            continue;
                        }
                    };
                    if let Some(resp) = self.handle(ctx, req).await {
                        write_json_line(&mut writer, &resp).await?;
                    }
                }
            }
        }
    }

    /// Serves newline-delimited JSON-RPC 2.0 MCP requests over process stdin/stdout.
    pub async fn serve_stdio(&self, ctx: &ExecutionContext) -> io::Result<()> {
        self.serve_stdio_with_limit(ctx, MAX_STDIO_LINE_BYTES).await
    }

    /// Serves newline-delimited JSON-RPC 2.0 MCP requests over process stdin/stdout
    /// with a custom maximum line byte limit.
    pub async fn serve_stdio_with_limit(
        &self,
        ctx: &ExecutionContext,
        max_line_bytes: usize,
    ) -> io::Result<()> {
        let reader = BufReader::new(tokio::io::stdin());
        let writer = tokio::io::stdout();
        self.serve_io_with_limit(ctx, reader, writer, max_line_bytes)
            .await
    }
}

enum LineFrame {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<LineFrame> {
    let mut buf = Vec::new();
    let mut oversized = false;

    loop {
        let (consumed, finished) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if oversized {
                    return Ok(LineFrame::TooLarge);
                }
                if buf.is_empty() {
                    return Ok(LineFrame::Eof);
                }
                return Ok(LineFrame::Line(buf));
            }

            let newline = available.iter().position(|&b| b == b'\n');
            let (consumed, chunk_len, finished) = match newline {
                Some(pos) => (pos + 1, pos, true),
                None => (available.len(), available.len(), false),
            };

            if !oversized {
                if buf.len().saturating_add(chunk_len) > max_bytes {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..chunk_len]);
                }
            }

            (consumed, finished)
        };

        reader.consume(consumed);

        if finished {
            if oversized {
                return Ok(LineFrame::TooLarge);
            }
            return Ok(LineFrame::Line(buf));
        }
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &JsonRpcResponse,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

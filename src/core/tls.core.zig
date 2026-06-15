//! TLS server termination contract for SentryGate.
//!
//! `tlsopt.core.zig` selects this module when the binary is built with
//! `-Dtls=true`. The shape of the API is what the engine consumes: a
//! long-lived `SslContext` constructed once at startup, plus per-connection
//! `SslConn` objects that expose `Io.Reader` / `Io.Writer` interfaces
//! compatible with the rest of the gateway's serve loop.
//!
//! Today the bodies are a fail-safe stub. `accept` always returns
//! `error.TlsNotImplemented`, so engines configured with `ssl_enabled = true`
//! refuse incoming TLS connections cleanly without a panic. The OpenSSL
//! backend (Phase 4 in the roadmap) replaces these bodies — the type surface
//! and the engine contract stay the same, so the swap is mechanical.

const std = @import("std");
const Io = std.Io;

pub const Error = error{
    /// Backend not yet wired up. Build with the OpenSSL implementation once
    /// Phase 4 lands.
    TlsNotImplemented,
    /// Cert or key file was missing, malformed, or the algorithms didn't
    /// match. Phase 4 surfaces the OpenSSL error string here.
    TlsCertLoadFailed,
    /// SSL_accept failed: handshake error, protocol mismatch, or client
    /// disconnected mid-handshake.
    TlsHandshakeFailed,
};

/// PEM cert + key file paths from `[server] cert_path` / `key_path`.
pub const Options = struct {
    cert_path: []const u8,
    key_path: []const u8,
};

/// Long-lived TLS server context. Owns the certificate chain and private key.
/// Construct once at startup; reuse for every accepted connection.
pub const SslContext = struct {
    /// Build a server context from PEM cert + key files.
    /// Phase 4: load files, build SSL_CTX, bind cert + key, set min TLS 1.2.
    pub fn init(_: Options) Error!SslContext {
        return error.TlsNotImplemented;
    }

    /// Free the underlying OpenSSL state. Safe to call only once.
    pub fn deinit(_: *SslContext) void {}

    /// Drive the TLS handshake on a freshly-accepted socket FD. Returns a
    /// per-connection `SslConn` that the engine then serves HTTP over.
    /// Phase 4: SSL_new + SSL_set_fd + SSL_accept loop.
    pub fn accept(_: *SslContext, _: c_int) Error!SslConn {
        return error.TlsNotImplemented;
    }
};

/// One TLS-terminated client connection. The engine pulls reader/writer pairs
/// off this and runs its normal HTTP serve loop on top of them.
pub const SslConn = struct {
    /// Phase 4: SSL_shutdown then SSL_free.
    pub fn close(_: *SslConn) void {}

    /// Buffered reader sourcing decrypted bytes from SSL_read. The stub
    /// returns an `Io.Reader` over an empty slice — engine never reaches it
    /// because `accept` errors first.
    pub fn reader(_: *SslConn, buf: []u8) ReaderShim {
        _ = buf;
        return .{ .interface = Io.Reader.fixed("") };
    }

    /// Buffered writer sinking encrypted bytes via SSL_write. Stub returns a
    /// fixed-buffer writer; never reached.
    pub fn writer(_: *SslConn, buf: []u8) WriterShim {
        return .{ .interface = Io.Writer.fixed(buf) };
    }
};

/// Mirrors the layout of std's socket reader so engine code can write
/// `var sr = conn.reader(&buf); const r = &sr.interface;` uniformly across
/// plain and TLS connections.
pub const ReaderShim = struct { interface: Io.Reader };
pub const WriterShim = struct { interface: Io.Writer };

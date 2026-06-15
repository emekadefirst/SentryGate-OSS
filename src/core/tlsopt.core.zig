//! Compile-time TLS feature flag accessor.
//!
//! `build_options` is injected by build.zig. When TLS is disabled, the OpenSSL
//! C import in tls.core.zig is never referenced, so the gateway compiles with
//! zero system dependencies. When enabled (`-Dtls=true`), the real TLS module
//! is wired in.

const build_options = @import("build_options");

/// True when the binary was built with `-Dtls=true`.
pub const enabled: bool = build_options.tls;

/// The TLS implementation, resolved at comptime. When TLS is disabled this is
/// a stub with a matching `SslContext` type so the engine field and main.zig
/// agree on a single type (no duplicate-struct mismatch).
pub const impl = if (enabled) @import("tls.core.zig") else struct {
    pub const SslContext = struct {
        pub fn deinit(_: *SslContext) void {}
        pub fn accept(_: *SslContext, _: c_int) !SslConn {
            return error.TlsDisabled;
        }
    };
    pub const SslConn = struct {};
};

// SPDX-License-Identifier: Apache-2.0

//! What the serve suites share to start the real `registry-document-generation` binary on
//! a loopback port and to wait until it answers there.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::FileExt as _;
use std::sync::Mutex;
use std::time::Duration;

use registry_platform_testing::ReservedPort;

/// A loopback port for a server the test starts, on `127.0.0.1`. See
/// [`reserved_port_on`].
pub fn reserved_port() -> u16 {
    reserved_port_on(Ipv4Addr::LOCALHOST.into())
}

/// A port on `ip` for a server the test starts. It stays reserved until the
/// test process ends, so no other socket can take it before the server binds
/// it or between two runs of the server.
pub fn reserved_port_on(ip: IpAddr) -> u16 {
    static RESERVED: Mutex<Vec<ReservedPort>> = Mutex::new(Vec::new());
    let reserved = ReservedPort::on(ip);
    let port = reserved.port();
    RESERVED.lock().expect("reserved test ports").push(reserved);
    port
}

/// Everything the server has written to `stderr`, its standard error file,
/// so far. The file is read with `read_exact_at`, which leaves untouched
/// the file offset the child writes at.
pub fn server_output(stderr: &File) -> String {
    let length = stderr.metadata().expect("server stderr metadata").len();
    let mut output = vec![0; usize::try_from(length).expect("server stderr length")];
    stderr
        .read_exact_at(&mut output, 0)
        .expect("read server stderr");
    String::from_utf8_lossy(&output).into_owned()
}

/// Whether the listener on `port` answers `/health` as a Document Generation server does:
/// with 200 and the renderer version. Any failure means "not yet"; the caller
/// checks whether the server has exited and bounds the wait.
pub fn answers_render_health(address: impl ToSocketAddrs) -> bool {
    let Ok(mut stream) = TcpStream::connect(address) else {
        return false;
    };
    if stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .is_err()
        || stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .is_err()
    {
        return false;
    }
    let mut raw = Vec::new();
    if stream.read_to_end(&mut raw).is_err() {
        return false;
    }
    raw.starts_with(b"HTTP/1.1 200") && raw.windows(17).any(|w| w == b"\"rendererVersion\"")
}

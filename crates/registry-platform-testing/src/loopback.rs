// SPDX-License-Identifier: Apache-2.0
//! Loopback ports for tests that start another process, or that need a port
//! nothing answers on.
//!
//! Binding port 0, reading the number and closing the listener gives the port
//! back to the system, which can hand it to any other test or outgoing
//! connection before its intended owner binds it. These types keep the socket
//! open instead, so the port is never free.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::TcpSocket;

/// A loopback port kept for a process that will listen on it by number.
///
/// Hold the value until that process has stopped for good, including across
/// its restarts. The reserving socket never listens, so a connection is
/// refused until the owner listens.
///
/// On Linux a socket that set `SO_REUSEADDR`, as the listeners of the Rust
/// standard library, Tokio, Node.js and Python's `http.server` do, may listen
/// on the port while it is reserved. Other systems refuse that second bind, so
/// there the reservation is given up at once and only the number is kept.
#[derive(Debug)]
#[must_use = "the port is free again as soon as the reservation is dropped"]
pub struct ReservedPort {
    address: SocketAddr,
    _socket: Option<TcpSocket>,
}

impl ReservedPort {
    /// Reserve a port on `127.0.0.1`.
    pub fn new() -> Self {
        Self::on(Ipv4Addr::LOCALHOST.into())
    }

    /// Reserve a port on `ip`.
    pub fn on(ip: IpAddr) -> Self {
        let (address, socket) = bind(ip, true);
        Self {
            address,
            _socket: cfg!(target_os = "linux").then_some(socket),
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }

    /// `http://` and the address, with no trailing slash.
    pub fn origin(&self) -> String {
        format!("http://{}", self.address)
    }
}

impl Default for ReservedPort {
    fn default() -> Self {
        Self::new()
    }
}

/// A loopback port that refuses every connection while the value is held.
#[derive(Debug)]
#[must_use = "another listener can take the port as soon as the value is dropped"]
pub struct RefusingPort {
    address: SocketAddr,
    _socket: TcpSocket,
}

impl RefusingPort {
    /// Hold a refusing port on `127.0.0.1`.
    pub fn new() -> Self {
        let (address, socket) = bind(Ipv4Addr::LOCALHOST.into(), false);
        Self {
            address,
            _socket: socket,
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }

    /// `http://` and the address, with no trailing slash.
    pub fn origin(&self) -> String {
        format!("http://{}", self.address)
    }
}

impl Default for RefusingPort {
    fn default() -> Self {
        Self::new()
    }
}

fn bind(ip: IpAddr, reuse_address: bool) -> (SocketAddr, TcpSocket) {
    let socket = match ip {
        IpAddr::V4(_) => TcpSocket::new_v4(),
        IpAddr::V6(_) => TcpSocket::new_v6(),
    }
    .expect("open a loopback socket");
    socket
        .set_reuseaddr(reuse_address)
        .expect("set the loopback socket's address reuse");
    socket
        .bind(SocketAddr::new(ip, 0))
        .expect("bind a loopback port");
    let address = socket.local_addr().expect("read the bound loopback port");
    (address, socket)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        io::ErrorKind,
        net::{TcpListener, TcpStream},
    };

    use super::*;

    #[test]
    fn a_reserved_port_refuses_connections_until_its_owner_listens() {
        let reserved = ReservedPort::new();
        assert_eq!(
            TcpStream::connect(reserved.address()).unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
        for _ in 0..2 {
            // The owner may stop and listen again on the same port.
            let owner = TcpListener::bind(reserved.address()).expect("the owner listens");
            TcpStream::connect(reserved.address()).expect("the owner is reached");
            drop(owner);
        }
        assert_eq!(
            reserved.origin(),
            format!("http://127.0.0.1:{}", reserved.port())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reserved_port_goes_to_no_other_listener() {
        let reserved: Vec<_> = (0..64).map(|_| ReservedPort::new()).collect();
        let ports: HashSet<_> = reserved.iter().map(ReservedPort::port).collect();
        assert_eq!(ports.len(), reserved.len());
        let others: Vec<_> = (0..512)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("another listener"))
            .collect();
        for other in &others {
            assert!(!ports.contains(&other.local_addr().unwrap().port()));
        }
    }

    #[test]
    fn a_refusing_port_accepts_no_connection_and_no_listener() {
        let refusing = RefusingPort::new();
        assert_eq!(
            TcpStream::connect(refusing.address()).unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
        assert_eq!(
            TcpListener::bind(refusing.address()).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Loopback ports that a run chooses for the processes it starts.
//!
//! A run tells every product its address before the first product starts, and
//! each product then opens its own listener. A port that the run only chose and
//! released would be free until that moment, and any other program could take
//! it. On Linux the run therefore keeps a second socket bound to the port that
//! never listens. The system gives such a port to nobody else, and still lets a
//! process listen on it when both sockets set `SO_REUSEADDR`, as Node.js and
//! the listeners of the Rust products do. Other systems refuse that second
//! listener. There the port is free from the release until the process listens,
//! and the readiness wait reports a process that found it taken.

use std::{
    io,
    net::{SocketAddr, TcpListener},
    ops::Deref,
};

#[cfg(target_os = "linux")]
use std::sync::Arc;

/// Keeps a port from every other program while the run is not listening on it.
/// The port is free once the last copy is dropped.
#[derive(Clone, Debug)]
pub(super) struct PortClaim {
    address: SocketAddr,
    #[cfg(target_os = "linux")]
    _socket: Arc<tokio::net::TcpSocket>,
}

impl PortClaim {
    #[cfg(target_os = "linux")]
    fn new(address: SocketAddr) -> io::Result<Self> {
        let socket = if address.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        socket.set_reuseaddr(true)?;
        socket.bind(address)?;
        Ok(Self {
            address: socket.local_addr()?,
            _socket: Arc::new(socket),
        })
    }

    /// Listen on the claimed port again, after its process has stopped.
    pub(super) fn listen(&self) -> io::Result<ReservedListener> {
        Ok(ReservedListener {
            listener: TcpListener::bind(self.address)?,
            claim: self.clone(),
        })
    }
}

/// A listener that holds a port until a child process, or a server of this
/// process, takes the port over.
#[derive(Debug)]
pub(super) struct ReservedListener {
    listener: TcpListener,
    claim: PortClaim,
}

impl ReservedListener {
    /// Listen on `address`. The system chooses the port when it is zero.
    pub(super) fn bind(address: impl Into<SocketAddr>) -> io::Result<Self> {
        let address = address.into();
        // The claim comes first: a port with a listener takes no second socket.
        #[cfg(target_os = "linux")]
        return PortClaim::new(address)?.listen();
        #[cfg(not(target_os = "linux"))]
        {
            let listener = TcpListener::bind(address)?;
            let address = listener.local_addr()?;
            Ok(Self {
                listener,
                claim: PortClaim { address },
            })
        }
    }

    /// The claim that keeps the port after this listener has closed.
    pub(super) fn claim(&self) -> PortClaim {
        self.claim.clone()
    }

    /// The listener, for a server of this process.
    pub(super) fn into_listener(self) -> TcpListener {
        self.listener
    }

    /// Stop listening, so that a child process can listen on the port, and
    /// answer the claim to keep until that process has stopped.
    pub(super) fn hand_over(self) -> PortClaim {
        let Self { listener, claim } = self;
        // A process that another thread starts at this moment holds a copy of
        // the listener until its exec. A shutdown also ends that copy.
        #[cfg(target_os = "linux")]
        let _ = std::net::TcpStream::from(std::os::fd::OwnedFd::from(listener))
            .shutdown(std::net::Shutdown::Both);
        #[cfg(not(target_os = "linux"))]
        drop(listener);
        claim
    }
}

impl Deref for ReservedListener {
    type Target = TcpListener;

    fn deref(&self) -> &TcpListener {
        &self.listener
    }
}

/// Keep `claim` until the test process ends. Tests start a kept project again
/// and again, and in between its ports would be free for the other tests.
#[cfg(test)]
pub(super) fn keep_for_tests(claim: PortClaim) {
    static KEPT: std::sync::Mutex<Vec<PortClaim>> = std::sync::Mutex::new(Vec::new());
    KEPT.lock().unwrap().push(claim);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::ErrorKind,
        net::{Ipv4Addr, TcpStream},
    };

    fn reserve() -> ReservedListener {
        ReservedListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
    }

    #[test]
    fn a_reserved_port_refuses_another_listener_until_it_is_handed_over() {
        let reserved = reserve();
        let address = reserved.local_addr().unwrap();
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        assert_eq!(
            ReservedListener::bind(address).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        let claim = reserved.hand_over();
        for _ in 0..2 {
            // The process may stop and start again on the same port.
            let owner = TcpListener::bind(address).expect("the process listens");
            TcpStream::connect(address).expect("the process is reached");
            assert_eq!(claim.listen().unwrap_err().kind(), ErrorKind::AddrInUse);
            drop(owner);
        }
        let again = claim.listen().expect("the run holds the port again");
        assert_eq!(again.into_listener().local_addr().unwrap(), address);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_handed_over_port_goes_to_no_other_program() {
        let claims: Vec<_> = (0..64).map(|_| reserve().hand_over()).collect();
        // More listeners at once than the system would leave a free port out of
        // by chance, when it has just been given 64 of them back.
        let others: Vec<_> = (0..512)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        for other in &others {
            let other = other.local_addr().unwrap();
            assert!(claims.iter().all(|claim| claim.address != other));
        }
        for claim in &claims {
            assert_eq!(
                TcpStream::connect(claim.address).unwrap_err().kind(),
                ErrorKind::ConnectionRefused
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_copy_of_the_listener_in_a_starting_process_does_not_keep_the_port() {
        let reserved = reserve();
        let address = reserved.local_addr().unwrap();
        let copy = reserved.try_clone().unwrap();
        let _claim = reserved.hand_over();
        TcpListener::bind(address).expect("the process listens");
        drop(copy);
    }
}

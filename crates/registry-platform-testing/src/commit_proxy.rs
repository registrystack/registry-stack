// SPDX-License-Identifier: Apache-2.0

use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::{JoinHandle, JoinSet},
};

/// A plaintext loopback PostgreSQL proxy for a single isolated test.
/// It forwards requests unchanged, including COMMIT, and can withhold one
/// server reply. Other connections (including recovery reads) stay live.
pub struct CommitProxy {
    url: String,
    gate: Arc<Mutex<Option<Gate>>>,
    listener: JoinHandle<()>,
}

struct Gate {
    reached: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl CommitProxy {
    pub async fn start(database_url: &str) -> Self {
        let mut url = reqwest::Url::parse(database_url).expect("a PostgreSQL test URL");
        let targets: Vec<_> = url
            .socket_addrs(|| Some(5432))
            .expect("test database address")
            .into_iter()
            .filter(|addr| addr.ip().is_loopback())
            .collect();
        assert!(!targets.is_empty(), "a loopback test database is required");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        url.set_host(Some("127.0.0.1")).unwrap();
        url.set_port(Some(listener.local_addr().unwrap().port()))
            .unwrap();
        let gate = Arc::new(Mutex::new(None));
        let shared = Arc::clone(&gate);
        let listener = tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (client, _) = accepted.unwrap();
                        sessions.spawn(forward(client, targets.clone(), Arc::clone(&shared)));
                    }
                    Some(result) = sessions.join_next() => {
                        result.expect("proxy task").expect("PostgreSQL forwarding");
                    }
                }
            }
        });
        Self {
            url: url.into(),
            gate,
            listener,
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Run `between` after the server committed (or a deferred trigger
    /// raised "refused at commit") but before closing the client's socket.
    /// A missing reply fails the test even if the operation itself succeeded.
    pub async fn lose_reply<T, U>(
        &self,
        operation: impl Future<Output = T>,
        between: impl Future<Output = U>,
    ) -> (T, U) {
        let (reached, wait) = oneshot::channel();
        let (close, release) = oneshot::channel();
        assert!(self
            .gate
            .lock()
            .unwrap()
            .replace(Gate { reached, release })
            .is_none());
        let interrupt = async {
            wait.await.expect("the proxy intercepted the reply");
            let observed = between.await;
            close.send(()).expect("the client is still waiting");
            observed
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(operation, interrupt)
        })
        .await
        .expect("the commit and recovery finish within the deadline")
    }
}

impl Drop for CommitProxy {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

async fn forward(
    mut client: TcpStream,
    targets: Vec<SocketAddr>,
    gate: Arc<Mutex<Option<Gate>>>,
) -> io::Result<()> {
    let mut server = TcpStream::connect(targets.as_slice()).await?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    let (mut requests, mut replies) = client.split();
    let (responses, mut upstream) = server.split();
    let mut responses = BufReader::new(responses);
    let downstream = async {
        // PostgreSQL frames have a tag and a big-endian size including
        // the size field itself. TCP reads can split or combine frames.
        let mut header = [0; 5];
        let mut body = Vec::new();
        while responses.read(&mut header[..1]).await? != 0 {
            responses.read_exact(&mut header[1..]).await?;
            let size = u32::from_be_bytes(header[1..].try_into().unwrap());
            assert!(
                (4..=16 * 1024 * 1024).contains(&size),
                "invalid PostgreSQL test frame"
            );
            body.resize(size as usize - 4, 0);
            responses.read_exact(&mut body).await?;
            let refusal = b"Mrefused at commit\0";
            if (header[0] == b'C' && body == b"COMMIT\0")
                || (header[0] == b'E' && body.windows(refusal.len()).any(|field| field == refusal))
            {
                let pending = gate.lock().unwrap().take();
                if let Some(gate) = pending {
                    gate.reached.send(()).expect("the test is waiting");
                    gate.release
                        .await
                        .expect("the test releases the connection");
                    return Ok(());
                }
            }
            replies.write_all(&header).await?;
            replies.write_all(&body).await?;
        }
        Ok(())
    };
    tokio::select! {
        result = tokio::io::copy(&mut requests, &mut upstream) => result.map(|_| ()),
        result = downstream => result,
    }
}

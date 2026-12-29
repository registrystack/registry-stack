// SPDX-License-Identifier: Apache-2.0
//! One instance of a product on a Tokio runtime of its own.
//!
//! Products detach tasks: a served connection, a database connection or an
//! admitted evaluation outlives the future that started it. Ending the runtime
//! ends all of them, so a new instance starts without the remains of the last.

use super::supervisor::{Ended, Instance, Stop};
use std::{
    future::Future,
    net::SocketAddr,
    panic::{catch_unwind, AssertUnwindSafe},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
};

#[cfg(panic = "abort")]
compile_error!(
    "an aborting panic in one member would end every peer; build with panic = \"unwind\""
);

/// How long blocking work, such as the write of an audit entry, may hold up the
/// end of a runtime.
const RUNTIME_STOP: Duration = Duration::from_secs(5);

/// How long an ended product may still hold on to its runtime.
pub(super) enum Patience {
    Limited(Duration),
    /// Once this stop was requested, until its work is done. The host does not
    /// limit such a product either.
    UnlimitedOnceAsked(Stop),
}

impl Patience {
    /// `stop_within` is how long the host waits for the product itself.
    pub(super) fn of(stop_within: Option<Duration>, stop: &Stop) -> Self {
        match stop_within {
            Some(_) => Self::Limited(RUNTIME_STOP),
            None => Self::UnlimitedOnceAsked(stop.clone()),
        }
    }
}
/// The stack a main thread has, which the products are run on natively.
pub(super) const STACK_BYTES: usize = 8 * 1024 * 1024;

/// Run `serve` on a new thread and runtime named after the product. Shared
/// logs carry the thread name, so every line tells its product.
pub(super) fn start<F>(
    name: &'static str,
    workers: usize,
    listeners: Vec<SocketAddr>,
    patience: Patience,
    serve: impl FnOnce() -> F + Send + 'static,
) -> Instance
where
    F: Future<Output = Result<(), String>>,
{
    let (report, ended) = oneshot::channel();
    let (own, starting) = oneshot::channel();
    let answering = listeners[0];
    let thread = std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(STACK_BYTES)
        .spawn(move || {
            let serve = || async move {
                unused(&listeners)?;
                let _ = own.send(());
                serve().await
            };
            let _ = report.send(run(name, workers, patience, serve));
        });
    Instance {
        served: Box::pin(async move {
            if starting.await.is_err() {
                std::future::pending().await
            }
            answers(answering).await;
        }),
        ended: Box::pin(async move {
            let failed = |reason: &str| Ended {
                result: Err(reason.to_owned()),
                clean: true,
            };
            match thread {
                Ok(_) => ended
                    .await
                    .unwrap_or_else(|_| failed("its thread ended without a report")),
                Err(_) => failed("the host could not start a thread for it"),
            }
        }),
    }
}

fn run<F>(
    name: &'static str,
    workers: usize,
    patience: Patience,
    serve: impl FnOnce() -> F,
) -> Ended
where
    F: Future<Output = Result<(), String>>,
{
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name(name)
        .enable_all()
        .build()
    else {
        return Ended {
            result: Err("the host could not start a runtime for it".to_owned()),
            clean: true,
        };
    };
    // The panic hook has already printed the message and its location.
    let result = catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(async { serve().await })
    }))
    .unwrap_or_else(|_| Err("panicked; its message is on standard error".to_owned()));
    let stop_within = match patience {
        Patience::Limited(limit) => limit,
        Patience::UnlimitedOnceAsked(stop) if *stop.borrow() => {
            // This waits for every blocking thread that has begun its work.
            drop(runtime);
            return Ended {
                result,
                clean: true,
            };
        }
        // It ended by itself, so its peers must learn soon whether it can be
        // started again.
        Patience::UnlimitedOnceAsked(_) => RUNTIME_STOP,
    };
    let stopping = Instant::now();
    runtime.shutdown_timeout(stop_within);
    // The shutdown returns early only once every worker and blocking thread
    // has finished, and drops every task on the way.
    Ended {
        result,
        clean: stopping.elapsed() < stop_within,
    }
}

/// Refuse to start on a listener that something else holds. That program would
/// answer in the product's place and count as the product serving.
pub(super) fn unused(listeners: &[SocketAddr]) -> Result<(), String> {
    for listener in listeners {
        std::net::TcpListener::bind(listener)
            .map_err(|error| format!("could not bind {listener}: {error}"))?;
    }
    Ok(())
}

/// Resolve once the product answers HTTP on its listener. An accepted
/// connection proves less: the kernel accepts for a socket that is bound while
/// the product behind it is still starting, as Notifications does. Any answer
/// counts, since readiness also depends on services outside this host.
pub(super) async fn answers(mut listener: SocketAddr) {
    if listener.ip().is_unspecified() {
        listener.set_ip(match listener {
            SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    loop {
        if let Ok(Ok(true)) = tokio::time::timeout(Duration::from_secs(5), answered(listener)).await
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn answered(listener: SocketAddr) -> std::io::Result<bool> {
    let mut stream = TcpStream::connect(listener).await?;
    // Without a listener, a local connection can be given its own target as
    // its source and then reads back what it sent.
    if stream.local_addr()? == listener {
        return Ok(false);
    }
    let request = format!("GET /health HTTP/1.1\r\nHost: {listener}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    Ok(stream.read(&mut [0; 5]).await? > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_testing::ReservedPort;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    const BRIEF: Patience = Patience::Limited(RUNTIME_STOP);

    struct Running(Arc<AtomicUsize>);
    impl Drop for Running {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// The live threads carrying this name.
    #[cfg(target_os = "linux")]
    fn threads(name: &str) -> usize {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("comm")).ok())
            .filter(|thread| thread.trim() == name)
            .count()
    }

    #[tokio::test]
    async fn detached_tasks_and_threads_end_with_their_instance() {
        let tasks = Arc::new(AtomicUsize::new(0));
        let nowhere = ReservedPort::new();
        for _ in 0..20 {
            let count = tasks.clone();
            let listeners = vec![nowhere.address()];
            let instance = start("detaching", 2, listeners, BRIEF, move || async move {
                for _ in 0..4 {
                    count.fetch_add(1, Ordering::SeqCst);
                    let running = Running(count.clone());
                    tokio::spawn(async move {
                        let _running = running;
                        std::future::pending::<()>().await;
                    });
                }
                tokio::task::spawn_blocking(|| {}).await.unwrap();
                #[cfg(target_os = "linux")]
                assert!(threads("detaching") >= 3);
                Err("worker stopped".to_owned())
            });
            let ended = instance.ended.await;
            assert_eq!(ended.result, Err("worker stopped".to_owned()));
            assert!(ended.clean);
            assert_eq!(tasks.load(Ordering::SeqCst), 0);
        }
        // A thread that has sent its report may take a moment to leave.
        #[cfg(target_os = "linux")]
        tokio::time::timeout(Duration::from_secs(10), async {
            while threads("detaching") > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no thread outlives its instance");
    }

    #[tokio::test]
    async fn a_panic_is_reported_as_that_members_failure() {
        let nowhere = ReservedPort::new();
        let ended = start("panicking", 1, vec![nowhere.address()], BRIEF, || async {
            panic!("expected")
        })
        .ended
        .await;
        assert!(ended.result.unwrap_err().starts_with("panicked"));
        assert!(ended.clean);
    }

    #[tokio::test]
    async fn blocking_work_past_the_bound_is_reported_as_left_behind() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let bound = Patience::Limited(Duration::from_millis(50));
        let nowhere = ReservedPort::new();
        let listeners = vec![nowhere.address()];
        let ended = start("blocking", 1, listeners, bound, move || async move {
            let (taken, started) = oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = taken.send(());
                held.recv()
            });
            started.await.unwrap();
            Ok(())
        })
        .ended
        .await;
        assert!(!ended.clean);
        drop(release);
    }

    #[tokio::test]
    async fn work_of_a_product_without_a_limit_is_finished_however_long_it_takes() {
        let (_asked, stop) = tokio::sync::watch::channel(true);
        let written = Arc::new(AtomicUsize::new(0));
        let count = written.clone();
        let late = RUNTIME_STOP + Duration::from_millis(500);
        let patience = Patience::of(None, &stop);
        let nowhere = ReservedPort::new();
        let listeners = vec![nowhere.address()];
        let ended = start("unlimited", 1, listeners, patience, move || async move {
            let (taken, started) = oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = taken.send(());
                std::thread::sleep(late);
                count.fetch_add(1, Ordering::SeqCst);
            });
            started.await.unwrap();
            Ok(())
        })
        .ended
        .await;
        assert_eq!(ended.result, Ok(()));
        assert!(ended.clean);
        assert_eq!(written.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn another_program_on_a_listener_fails_the_instance_and_never_serves() {
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken = other.local_addr().unwrap();
        let answering = tokio::spawn(async move {
            loop {
                let (mut stream, _) = other.accept().await.unwrap();
                let _ = stream.write_all(b"HTTP/1.1 200 \r\n\r\n").await;
            }
        });
        let api_taken = vec![taken];
        let nowhere = ReservedPort::new();
        let metrics_taken = vec![nowhere.address(), taken];
        for listeners in [api_taken, metrics_taken] {
            let Instance { served, ended } = start("colliding", 1, listeners, BRIEF, || async {
                panic!("must not start")
            });
            let result = ended.await.result.unwrap_err();
            assert!(
                result.contains(&format!("could not bind {taken}")),
                "{result}"
            );
            assert!(tokio::time::timeout(Duration::from_millis(300), served)
                .await
                .is_err());
        }
        answering.abort();
    }

    #[tokio::test]
    async fn a_bound_listener_has_not_served_until_it_answers() {
        let socket = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let served = answers(socket.local_addr().unwrap());
        tokio::pin!(served);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut served)
                .await
                .is_err()
        );
        let answering = async {
            loop {
                let (mut stream, _) = socket.accept().await.unwrap();
                let _ = stream.write_all(b"HTTP/1.1 503 \r\n\r\n").await;
            }
        };
        tokio::select! {
            () = served => {}
            () = answering => {}
        }
    }
}

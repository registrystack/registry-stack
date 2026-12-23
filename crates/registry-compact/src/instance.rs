// SPDX-License-Identifier: Apache-2.0
//! One instance of a product on a Tokio runtime of its own.
//!
//! Products detach tasks: a served connection, a database connection or an
//! admitted evaluation outlives the future that started it. Ending the runtime
//! ends all of them, so a new instance starts without the remains of the last.

use super::supervisor::{Ended, Instance};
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

/// How long blocking work may hold up the end of a runtime.
const RUNTIME_STOP: Duration = Duration::from_secs(5);
/// The stack a main thread has, which the products are run on natively.
const STACK_BYTES: usize = 8 * 1024 * 1024;

/// Run `serve` on a new thread and runtime named after the product. Shared
/// logs carry the thread name, so every line tells its product.
pub(super) fn start<F>(
    name: &'static str,
    workers: usize,
    listener: SocketAddr,
    serve: impl FnOnce() -> F + Send + 'static,
) -> Instance
where
    F: Future<Output = Result<(), String>>,
{
    start_bounded(name, workers, listener, RUNTIME_STOP, serve)
}

fn start_bounded<F>(
    name: &'static str,
    workers: usize,
    listener: SocketAddr,
    stop_within: Duration,
    serve: impl FnOnce() -> F + Send + 'static,
) -> Instance
where
    F: Future<Output = Result<(), String>>,
{
    let (report, ended) = oneshot::channel();
    let thread = std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(STACK_BYTES)
        .spawn(move || {
            let _ = report.send(run(name, workers, stop_within, serve));
        });
    Instance {
        served: Box::pin(answers(listener)),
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
    stop_within: Duration,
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
    let stopping = Instant::now();
    runtime.shutdown_timeout(stop_within);
    // The shutdown returns early only once every worker and blocking thread
    // has finished, and drops every task on the way.
    Ended {
        result,
        clean: stopping.elapsed() < stop_within,
    }
}

/// Resolve once the product answers HTTP on its listener. An accepted
/// connection proves less: the kernel accepts for a socket that is bound while
/// the product behind it is still starting, as Messaging does. Any answer
/// counts, since readiness also depends on services outside this host.
async fn answers(mut listener: SocketAddr) {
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
    let request = format!("GET /health HTTP/1.1\r\nHost: {listener}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    Ok(stream.read(&mut [0; 5]).await? > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    fn nowhere() -> SocketAddr {
        ([127, 0, 0, 1], 9).into()
    }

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
        for _ in 0..20 {
            let count = tasks.clone();
            let instance = start("detaching", 2, nowhere(), move || async move {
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
        let ended = start("panicking", 1, nowhere(), || async { panic!("expected") })
            .ended
            .await;
        assert!(ended.result.unwrap_err().starts_with("panicked"));
        assert!(ended.clean);
    }

    #[tokio::test]
    async fn blocking_work_past_the_bound_is_reported_as_left_behind() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let bound = Duration::from_millis(50);
        let ended = start_bounded("blocking", 1, nowhere(), bound, move || async move {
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

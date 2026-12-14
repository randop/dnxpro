//! Deadlock strategies against this codebase (see `docs/deadlock-testing.md`):
//!
//! * **Deadlock-aware synchronizer / detection harness** — `TrackedMutex`
//!   tracks per-thread held locks and the global lock-order graph, and
//!   rejects any acquisition that would close a cycle (DFS over the order
//!   graph), plus same-thread re-acquisition of a non-reentrant lock.
//! * **Deadlock-guided fault injection** — barrier-synchronized threads
//!   force the exact interleaving that would deadlock with plain mutexes.
//! * **Recovery** — after a rejected acquisition the thread drops its
//!   locks, retries in canonical order, and state invariants hold; a
//!   poisoned lock is recovered rather than wedging the test.
//! * **Watchdog tests against the real pipeline/store** — concurrent
//!   resolve-vs-reload and commit-vs-read workloads must finish inside a
//!   bounded budget; a timeout fails with "deadlock suspected" instead of
//!   hanging the suite forever.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::sync::mpsc;
use std::sync::{Arc, Barrier, Mutex, OnceLock};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Deadlock-aware synchronizer (test double)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct LockId(u64);

#[derive(Default)]
struct Graph {
    /// Lock-order edges: held -> acquired (registered at acquire time).
    order: HashMap<LockId, HashSet<LockId>>,
    /// LockId -> display name, for cycle rendering.
    names: HashMap<LockId, &'static str>,
    /// LockId -> holding thread, for diagnostics.
    holder: HashMap<LockId, std::thread::ThreadId>,
}

fn graph() -> &'static Mutex<Graph> {
    static GRAPH: OnceLock<Mutex<Graph>> = OnceLock::new();
    GRAPH.get_or_init(|| Mutex::new(Graph::default()))
}

thread_local! {
    static HELD: RefCell<Vec<(LockId, &'static str)>> = const { RefCell::new(Vec::new()) };
}

/// A detected lock-order cycle: lock names in cycle order, first repeated
/// at the end (for example `["A", "B", "A"]`).
#[derive(Debug, PartialEq, Eq)]
struct DeadlockCycle(Vec<&'static str>);

impl std::fmt::Display for DeadlockCycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lock-order cycle: {}", self.0.join(" -> "))
    }
}

fn find_path(
    order: &HashMap<LockId, HashSet<LockId>>,
    from: LockId,
    to: LockId,
) -> Option<Vec<LockId>> {
    if from == to {
        return Some(vec![from]);
    }
    let mut visited: HashSet<LockId> = HashSet::new();
    let mut stack = vec![(from, vec![from])];
    while let Some((node, path)) = stack.pop() {
        if !visited.insert(node) {
            continue;
        }
        for next in order.get(&node).into_iter().flatten() {
            if *next == to {
                let mut complete = path.clone();
                complete.push(to);
                return Some(complete);
            }
            let mut next_path = path.clone();
            next_path.push(*next);
            stack.push((*next, next_path));
        }
    }
    None
}

/// A mutex that tracks lock ownership and the global lock-order graph and
/// rejects acquisitions that would form a cycle, instead of deadlocking.
struct TrackedMutex<T> {
    id: LockId,
    name: &'static str,
    inner: Mutex<T>,
}

struct TrackedGuard<'a, T> {
    mutex: &'a TrackedMutex<T>,
    guard: std::sync::MutexGuard<'a, T>,
}

impl<T> TrackedMutex<T> {
    fn new(id: u64, name: &'static str, value: T) -> Self {
        graph()
            .lock()
            .expect("graph lock")
            .names
            .insert(LockId(id), name);
        Self {
            id: LockId(id),
            name,
            inner: Mutex::new(value),
        }
    }

    fn lock(&self) -> Result<TrackedGuard<'_, T>, DeadlockCycle> {
        const MAX_SPINS: u32 = 5_000;
        for _ in 0..MAX_SPINS {
            // Order-graph check first: registering held -> self must not
            // close a cycle, and self must not already be held by us.
            {
                let mut graph = graph().lock().expect("graph lock");
                let held = HELD.with(|held| held.borrow().clone());
                if held.iter().any(|(id, _)| *id == self.id) {
                    return Err(DeadlockCycle(vec![self.name, self.name]));
                }
                for (held_id, held_name) in &held {
                    if let Some(path) = find_path(&graph.order, self.id, *held_id) {
                        let mut cycle = vec![*held_name];
                        for node in &path {
                            cycle.push(graph.names.get(node).copied().unwrap_or("<unknown>"));
                        }
                        return Err(DeadlockCycle(cycle));
                    }
                }
                for (held_id, _) in &held {
                    graph.order.entry(*held_id).or_default().insert(self.id);
                }
            }
            match self.inner.try_lock() {
                Ok(guard) => {
                    HELD.with(|held| held.borrow_mut().push((self.id, self.name)));
                    graph()
                        .lock()
                        .expect("graph lock")
                        .holder
                        .insert(self.id, std::thread::current().id());
                    return Ok(TrackedGuard { mutex: self, guard });
                }
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    // Recovery: a panicked holder must not wedge everyone.
                    HELD.with(|held| held.borrow_mut().push((self.id, self.name)));
                    graph()
                        .lock()
                        .expect("graph lock")
                        .holder
                        .insert(self.id, std::thread::current().id());
                    return Ok(TrackedGuard {
                        mutex: self,
                        guard: poisoned.into_inner(),
                    });
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        Err(DeadlockCycle(vec!["timeout waiting for", self.name]))
    }
}

impl<T> Deref for TrackedGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for TrackedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for TrackedGuard<'_, T> {
    fn drop(&mut self) {
        HELD.with(|held| held.borrow_mut().retain(|(id, _)| *id != self.mutex.id));
        let me = std::thread::current().id();
        let mut graph = graph().lock().expect("graph lock");
        if graph.holder.get(&self.mutex.id) == Some(&me) {
            graph.holder.remove(&self.mutex.id);
        }
    }
}

// ---------------------------------------------------------------------------
// Directed fault-injection tests (synthetic lock pairs)
// ---------------------------------------------------------------------------

/// Poll the order graph until `from -> to` has been registered (used to
/// make the fault-injection interleaving deterministic).
fn wait_for_order_edge(from: LockId, to: LockId) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        {
            let graph = graph().lock().expect("graph lock");
            if graph
                .order
                .get(&from)
                .is_some_and(|edges| edges.contains(&to))
            {
                return;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "edge {from:?} -> {to:?} was never registered"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn opposite_lock_order_is_rejected_not_deadlocked() {
    let a = Arc::new(TrackedMutex::new(1, "A", 0u32));
    let b = Arc::new(TrackedMutex::new(2, "B", 0u32));
    let barrier = Arc::new(Barrier::new(2));

    let thread_a = {
        let a = Arc::clone(&a);
        let b = Arc::clone(&b);
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            let mut ga = a.lock().expect("thread A locks A first");
            *ga += 1;
            barrier.wait(); // both threads now hold their first lock
                            // Registers A -> B at attempt time, then spins until B drops.
            let mut gb = b.lock().expect("A then B is the canonical order");
            *gb += 10;
        })
    };
    let thread_b = {
        let a = Arc::clone(&a);
        let b = Arc::clone(&b);
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            let _gb = b.lock().expect("thread B locks B first");
            barrier.wait(); // both threads now hold their first lock
            wait_for_order_edge(LockId(1), LockId(2)); // A -> B registered
                                                       // Holding B and asking for A closes the cycle A -> B -> A.
            match a.lock() {
                Ok(_) => panic!("B-then-A acquisition must be rejected as a cycle"),
                Err(cycle) => cycle,
            }
            // `_gb` drops here: recovery releases B for everyone else.
        })
    };

    thread_a.join().expect("thread A completes");
    let cycle = thread_b.join().expect("thread B completes");
    assert!(
        cycle.0.contains(&"A") && cycle.0.contains(&"B"),
        "cycle must name both locks, got {cycle}"
    );

    // Recovery: canonical order A -> B still works and sees both writes.
    let mut ga = a.lock().expect("recovery locks A");
    let mut gb = b.lock().expect("recovery locks B in canonical order");
    assert_eq!(*ga, 1, "A write from thread A survives");
    assert_eq!(*gb, 10, "B write from thread A survives");
    *ga += 100;
    *gb += 100;
}

#[test]
fn same_thread_reacquisition_is_a_cycle() {
    let a = TrackedMutex::new(3, "C", 0u32);
    let _guard = a.lock().expect("first acquisition");
    let err = a
        .lock()
        .err()
        .expect("re-acquiring a held non-reentrant lock must be rejected");
    assert_eq!(err.0, vec!["C", "C"]);
    drop(_guard);
    let _again = a.lock().expect("lock succeeds after release");
}

#[test]
fn poisoned_tracked_lock_recovers() {
    let a = Arc::new(TrackedMutex::new(4, "D", 0u32));
    let writer = {
        let a = Arc::clone(&a);
        std::thread::spawn(move || {
            let mut guard = a.lock().expect("writer locks");
            *guard = 41;
            panic!("injected panic while holding D");
        })
    };
    assert!(writer.join().is_err(), "writer thread panicked as injected");

    let mut guard = a.lock().expect("poisoned lock recovers instead of wedging");
    assert_eq!(*guard, 41, "value written before the panic survives");
    *guard = 42;
}

// ---------------------------------------------------------------------------
// Watchdog helpers for real-codebase concurrency tests
// ---------------------------------------------------------------------------

fn watchdog<T>(receiver: &mpsc::Receiver<T>, what: &str) -> T {
    match receiver.recv_timeout(Duration::from_secs(15)) {
        Ok(value) => value,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("deadlock suspected: {what} did not finish within 15s")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            panic!("deadlock suspected: {what} worker exited without reporting")
        }
    }
}

fn router_query() -> dnxpro::core::codec::Message {
    use dnxpro::core::codec::{self, Header, Message, Name, Question};
    Message {
        header: Header {
            id: 0xD10C,
            rd: true,
            ..Header::default()
        },
        questions: vec![Question {
            name: Name::from_ascii("router.lan").expect("name"),
            qtype: codec::rtype::A,
            qclass: codec::CLASS_IN,
        }],
        ..Message::default()
    }
}

#[test]
fn pipeline_rebuild_during_resolution_completes() {
    use dnxpro::core::config::Config;
    use dnxpro::core::pipeline::Pipeline;
    use dnxpro::storage::model::Dataset;

    let config = Config::from_toml_str(
        r#"
[server]
listen = ["127.0.0.1:0"]
workers = 2
max_inflight = 16
domain_needed = false
bogus_priv = false

[acl]
allow = ["127.0.0.0/8"]

[forward]
mode = "failover"
timeout_ms = 300

[storage]
path = "/unused-in-pipeline-test"

[local]
hosts_files = []

[[local.address]]
name = "router.lan"
addr = ["192.168.1.1"]
"#,
    )
    .expect("config");
    let dataset = Dataset::default();
    let capabilities = dnxpro::io::uring::probe().expect("io_uring probe");
    let pipeline = Arc::new(
        Pipeline::new(
            config,
            &dataset,
            capabilities,
            vec!["127.0.0.1:0".to_owned()],
        )
        .expect("pipeline"),
    );
    let dataset = Arc::new(dataset);

    let gate = Arc::new(std::sync::atomic::AtomicUsize::new(3));
    let (done_tx, done_rx) = mpsc::channel();
    for _ in 0..2 {
        let pipeline = Arc::clone(&pipeline);
        let done_tx = done_tx.clone();
        let gate = gate.clone();
        std::thread::spawn(move || {
            rendezvous(&gate);
            let query = router_query();
            for _ in 0..50 {
                let resolution =
                    pipeline.resolve_message(&query, IpAddr::from([127, 0, 0, 1]), false);
                assert_eq!(resolution.response.header.rcode, 0);
            }
            let _ = done_tx.send(());
        });
    }
    drop(done_tx);
    let reloader_pipeline = Arc::clone(&pipeline);
    let reloader_dataset = Arc::clone(&dataset);
    let (reload_tx, reload_rx) = mpsc::channel();
    std::thread::spawn(move || {
        rendezvous(&gate);
        for _ in 0..20 {
            reloader_pipeline
                .rebuild_index(&reloader_dataset)
                .expect("rebuild index");
        }
        let _ = reload_tx.send(());
    });

    watchdog(&reload_rx, "pipeline rebuild loop");
    // Both resolver threads report on the same channel; collect both.
    for _ in 0..2 {
        watchdog(&done_rx, "pipeline resolver threads");
    }
}

#[test]
fn store_concurrent_commits_and_reads_complete() {
    use dnxpro::core::codec;
    use dnxpro::storage::model::StoredRrset;
    use dnxpro::storage::store::{Store, StoreOptions};

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(
        Store::open(StoreOptions {
            dir: dir.path().to_path_buf(),
            max_dataset_bytes: 2 * 1024 * 1024,
            max_records: 10_000,
            max_commits_per_minute: 0,
            min_free_bytes: 0,
        })
        .expect("open")
        .store,
    );

    let (done_tx, done_rx) = mpsc::channel();
    let gate = Arc::new(std::sync::atomic::AtomicUsize::new(5));
    for thread_index in 0..3u32 {
        let store = Arc::clone(&store);
        let done_tx = done_tx.clone();
        let gate = gate.clone();
        std::thread::spawn(move || {
            rendezvous(&gate);
            for i in 0..10 {
                store
                    .put_record(
                        StoredRrset {
                            name: format!("w{thread_index}-{i}.example.lan"),
                            rtype: codec::rtype::A,
                            class: codec::CLASS_IN,
                            ttl: 300,
                            rdatas: vec![vec![192, 0, 2, 1]],
                            flags: 0,
                        },
                        None,
                    )
                    .expect("put");
            }
            let _ = done_tx.send(());
        });
    }
    for _ in 0..2 {
        let store = Arc::clone(&store);
        let done_tx = done_tx.clone();
        let gate = gate.clone();
        std::thread::spawn(move || {
            rendezvous(&gate);
            for _ in 0..20 {
                let _snapshot = store.dataset();
                let _ = store.get_record("w0-0.example.lan", codec::rtype::A, codec::CLASS_IN);
            }
            let _ = done_tx.send(());
        });
    }
    drop(done_tx);
    for _ in 0..5 {
        watchdog(&done_rx, "store concurrent workers");
    }

    // Verify runs on the storage worker between commits; it must agree
    // with the published snapshot once writers quiesce.
    let message = store.verify().expect("verify after quiesce");
    assert!(message.contains("verified ok"), "verify message: {message}");
    assert_eq!(store.generation(), 30);
    assert_eq!(store.dataset().record_count(), 30);
}

fn rendezvous(gate: &std::sync::atomic::AtomicUsize) {
    use std::sync::atomic::Ordering;
    gate.fetch_sub(1, Ordering::SeqCst);
    let start = std::time::Instant::now();
    while gate.load(Ordering::SeqCst) > 0 {
        assert!(start.elapsed() < Duration::from_secs(3), "start timeout");
        std::thread::yield_now();
    }
}

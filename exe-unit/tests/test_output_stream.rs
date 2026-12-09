//! Streaming of command output (`StreamExecBatchResults`) through a whole
//! ExeUnit, in-process.
//!
//! The runtime is a small shell script in process-per-command mode, so the
//! commands are real processes writing to real pipes, but no VM, no GSB router
//! and no network is involved: the test plays the GSB and reads the reply
//! channel of the streaming call itself, at its own pace.
//!
//! The tests run one at a time, each in a child process of its own (see
//! [`run`]).
#![cfg(unix)]

use std::future::Future;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actix::Addr;
use futures::channel::mpsc;
use futures::StreamExt;

use ya_client_model::activity::{
    Capture, CaptureFormat, CaptureMode, CommandOutput, CommandResult, ExeScriptCommand,
    ExeScriptCommandResult, RuntimeEvent, RuntimeEventKind,
};
use ya_core_model::activity::{Exec, GetExecBatchResults, RpcMessageError, StreamExecBatchResults};
use ya_exe_unit::message::{GetBatchResults, GetState, GetStateResponse};
use ya_exe_unit::runtime::process::RuntimeProcess;
use ya_exe_unit::state::{State, StatePair};
use ya_exe_unit::{exe_unit, ExeUnit, ExeUnitConfig, RunArgs, SuperviseCli};
use ya_service_bus::{RpcEnvelope, RpcStreamCall};

const MIB: u64 = 1024 * 1024;
/// Output bytes that may be held anywhere between the command and the reader
/// (pipes, ExeUnit buffers, the reply channel). The ExeUnit itself keeps a few
/// MiB; anything near the size of the output means there is no backpressure.
const IN_FLIGHT_LIMIT: u64 = 16 * MIB;
/// The ExeUnit waits this long for a first reader before it stops holding the
/// command back (plus a margin for slow CI machines).
const READER_GRACE_WITH_MARGIN: Duration = Duration::from_secs(25);

/// A runtime for process-per-command mode: `deploy` and `start` do nothing,
/// `run --entrypoint=<bin> -- <args>` executes `<bin> <args>`.
const RUNTIME_SCRIPT: &str = r#"#!/bin/sh
while [ "$#" -gt 0 ]; do
  case "$1" in
    deploy|start) exit 0 ;;
    run) shift; break ;;
    *) shift ;;
  esac
done
entrypoint="${1#--entrypoint=}"
shift
[ "$1" = "--" ] && shift
exec "$entrypoint" "$@"
"#;

type Reply = Result<RuntimeEvent, RpcMessageError>;

struct Harness {
    dir: tempdir::TempDir,
    addr: Addr<ExeUnit<RuntimeProcess>>,
}

impl Harness {
    async fn start(name: &str) -> Harness {
        let _ = env_logger::builder().is_test(true).try_init();

        let dir = tempdir::TempDir::new(name).unwrap();
        let runtime = dir.path().join("runtime.sh");
        std::fs::write(&runtime, RUNTIME_SCRIPT).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();

        // The agreement of the other tests, without an image to download.
        let resource = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/resources/agreement.json");
        let mut agreement: serde_json::Value =
            serde_json::from_slice(&std::fs::read(resource).unwrap()).unwrap();
        agreement["demand"]["properties"]["golem"]["srv"]["comp"]
            .as_object_mut()
            .unwrap()
            .remove("task_package");
        let agreement_path = dir.path().join("agreement.json");
        std::fs::write(&agreement_path, serde_json::to_vec(&agreement).unwrap()).unwrap();

        let config = ExeUnitConfig {
            args: RunArgs {
                agreement: agreement_path,
                work_dir: dir.path().join("work"),
                cache_dir: dir.path().join("cache"),
            },
            binary: runtime,
            runtime_args: vec![],
            service_id: None,
            report_url: None,
            supervise: SuperviseCli {
                hardware: false,
                image: false,
            },
            sec_key: None,
            requestor_pub_key: None,
        };
        let addr = exe_unit(config).await.unwrap();
        let harness = Harness { dir, addr };

        harness
            .await_state(StatePair(State::Initialized, None))
            .await;
        let batch_id = harness
            .exec(vec![
                ExeScriptCommand::Deploy {
                    net: vec![],
                    progress: None,
                    env: Default::default(),
                    hosts: Default::default(),
                    hostname: None,
                    volumes: None,
                },
                ExeScriptCommand::Start { args: vec![] },
            ])
            .await;
        let results = harness
            .wait_for_batch(&batch_id, Duration::from_secs(30))
            .await;
        assert!(results.iter().all(|r| r.result == CommandResult::Ok));
        harness.await_state(StatePair(State::Ready, None)).await;
        harness
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    async fn await_state(&self, state: StatePair) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let GetStateResponse(current) = self.addr.send(GetState).await.unwrap();
            if current == state {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "ExeUnit is in state {:?}",
                current
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn exec(&self, exe_script: Vec<ExeScriptCommand>) -> String {
        let batch_id = hex::encode(rand::random::<[u8; 16]>());
        let msg = Exec {
            activity_id: String::new(),
            batch_id: batch_id.clone(),
            exe_script,
            timeout: None,
        };
        self.addr
            .send(RpcEnvelope::local(msg))
            .await
            .unwrap()
            .unwrap();
        batch_id
    }

    /// Opens `StreamExecBatchResults` like the GSB does: the reply channel holds
    /// 16 items and the reader decides how fast it is emptied.
    fn open_stream(&self, batch_id: &str) -> mpsc::Receiver<Reply> {
        let (reply, rx) = mpsc::channel(16);
        let call = RpcStreamCall {
            caller: "local".to_string(),
            addr: "/local/exeunit".to_string(),
            body: StreamExecBatchResults {
                activity_id: String::new(),
                batch_id: batch_id.to_string(),
            },
            reply,
        };
        let addr = self.addr.clone();
        actix_rt::spawn(async move {
            let _ = addr.send(call).await;
        });
        rx
    }

    /// Polls like a requestor that does not stream (`GetExecBatchResults`).
    async fn poll_results(&self, batch_id: &str, timeout: Duration) -> Vec<ExeScriptCommandResult> {
        let msg = GetExecBatchResults {
            activity_id: String::new(),
            batch_id: batch_id.to_string(),
            timeout: Some(timeout.as_secs_f32()),
            command_index: None,
        };
        self.addr
            .send(RpcEnvelope::local(msg))
            .await
            .unwrap()
            .unwrap()
    }

    /// Waits for the batch through the local message, which a requestor
    /// cannot send (so it says nothing about how the requestor reads results).
    async fn wait_for_batch(
        &self,
        batch_id: &str,
        timeout: Duration,
    ) -> Vec<ExeScriptCommandResult> {
        let deadline = Instant::now() + timeout;
        loop {
            let results = self
                .addr
                .send(GetBatchResults {
                    batch_id: batch_id.to_string(),
                    idx: None,
                })
                .await
                .unwrap()
                .0;
            if results.last().map(|r| r.is_batch_finished).unwrap_or(false) {
                return results;
            }
            assert!(
                Instant::now() < deadline,
                "batch {} not finished after {:?}: {:?}",
                batch_id,
                timeout,
                results
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn stream_capture(format: CaptureFormat) -> Option<Capture> {
    Some(Capture {
        stdout: Some(CaptureMode::Stream {
            limit: None,
            format: Some(format.clone()),
        }),
        stderr: Some(CaptureMode::Stream {
            limit: None,
            format: Some(format),
        }),
    })
}

fn sh(command: &str, capture: Option<Capture>) -> ExeScriptCommand {
    ExeScriptCommand::Run {
        entry_point: "/bin/sh".to_string(),
        args: vec!["-c".to_string(), command.to_string()],
        capture,
    }
}

fn bytes(output: &CommandOutput) -> &[u8] {
    match output {
        CommandOutput::Bin(bytes) => bytes,
        CommandOutput::Str(string) => string.as_bytes(),
    }
}

async fn next_event(rx: &mut mpsc::Receiver<Reply>, timeout: Duration) -> RuntimeEvent {
    match tokio::time::timeout(timeout, rx.next()).await {
        Err(_) => panic!("no stream event within {:?}", timeout),
        Ok(None) => panic!("the stream has ended"),
        Ok(Some(Err(e))) => panic!("stream error: {}", e),
        Ok(Some(Ok(event))) => event,
    }
}

/// Reads events until the `Finished` event of command `last`.
async fn read_until_finished(rx: &mut mpsc::Receiver<Reply>, last: usize) -> Vec<RuntimeEvent> {
    let mut events = Vec::new();
    loop {
        let event = next_event(rx, Duration::from_secs(30)).await;
        let done = event.index == last && matches!(event.kind, RuntimeEventKind::Finished { .. });
        events.push(event);
        if done {
            return events;
        }
    }
}

fn stdout_of(events: &[RuntimeEvent], index: usize) -> Vec<u8> {
    events
        .iter()
        .filter(|e| e.index == index)
        .filter_map(|e| match &e.kind {
            RuntimeEventKind::StdOut(out) => Some(bytes(out).to_vec()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn stderr_of(events: &[RuntimeEvent], index: usize) -> Vec<u8> {
    events
        .iter()
        .filter(|e| e.index == index)
        .filter_map(|e| match &e.kind {
            RuntimeEventKind::StdErr(out) => Some(bytes(out).to_vec()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn return_code(events: &[RuntimeEvent], index: usize) -> Option<i32> {
    events.iter().find_map(|e| match &e.kind {
        RuntimeEventKind::Finished { return_code, .. } if e.index == index => Some(*return_code),
        _ => None,
    })
}

/// Kinds of the events in order, e.g. `["started 0", "stdout 0", "finished 0"]`.
fn kinds(events: &[RuntimeEvent]) -> Vec<String> {
    events
        .iter()
        .map(|e| {
            let kind = match &e.kind {
                RuntimeEventKind::Started { .. } => "started",
                RuntimeEventKind::Finished { .. } => "finished",
                RuntimeEventKind::StdOut(_) => "stdout",
                RuntimeEventKind::StdErr(_) => "stderr",
                RuntimeEventKind::Progress(_) => "progress",
            };
            format!("{kind} {}", e.index)
        })
        .collect()
}

/// `seq 1 n` output.
fn seq_output(n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 1..=n {
        writeln!(out, "{i}").unwrap();
    }
    out
}

/// Deterministic, position dependent test data.
fn pattern_byte(offset: u64) -> u8 {
    (offset.wrapping_mul(31) ^ (offset >> 13)) as u8
}

fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success());
}

/// Writes `total` bytes of the pattern into the FIFO from a thread, counting
/// what the command has taken so far.
fn write_pattern(fifo: PathBuf, total: u64) -> Arc<AtomicU64> {
    let written = Arc::new(AtomicU64::new(0));
    let counter = written.clone();
    std::thread::spawn(move || {
        let mut file = std::fs::OpenOptions::new().write(true).open(fifo).unwrap();
        let mut block = vec![0u8; 64 * 1024];
        let mut offset = 0u64;
        while offset < total {
            let len = block.len().min((total - offset) as usize);
            for (i, b) in block[..len].iter_mut().enumerate() {
                *b = pattern_byte(offset + i as u64);
            }
            if file.write_all(&block[..len]).is_err() {
                return;
            }
            offset += len as u64;
            counter.store(offset, Ordering::SeqCst);
        }
    });
    written
}

/// Hundreds of MiB through a reader that first reads nothing and then reads
/// slowly: the command must be held back (memory stays bounded) and every
/// byte must arrive, in order, followed by `Finished`.
async fn large_output_slow_reader_bounded_and_complete() {
    const TOTAL: u64 = 256 * MIB;

    let harness = Harness::start("stream-large").await;
    let fifo = harness.path("fifo");
    mkfifo(&fifo);
    let written = write_pattern(fifo.clone(), TOTAL);

    let batch_id = harness
        .exec(vec![sh(
            &format!("cat {}", fifo.display()),
            stream_capture(CaptureFormat::Bin),
        )])
        .await;
    let mut rx = harness.open_stream(&batch_id);

    // The reader is there but reads nothing.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let held = written.load(Ordering::SeqCst);
    assert!(
        held <= IN_FLIGHT_LIMIT,
        "no backpressure: the command wrote {} MiB while the reader read nothing",
        held / MIB
    );

    // Now read everything, slowly.
    let mut received = 0u64;
    let mut max_in_flight = 0u64;
    let mut since_pause = 0u64;
    let mut finished = None;
    while finished.is_none() {
        let event = next_event(&mut rx, Duration::from_secs(60)).await;
        match &event.kind {
            RuntimeEventKind::StdOut(out) => {
                let out = bytes(out);
                for (i, b) in out.iter().enumerate() {
                    let offset = received + i as u64;
                    if *b != pattern_byte(offset) {
                        panic!("wrong byte at offset {}: output lost or reordered", offset);
                    }
                }
                received += out.len() as u64;
                since_pause += out.len() as u64;
                let in_flight = written.load(Ordering::SeqCst).saturating_sub(received);
                max_in_flight = max_in_flight.max(in_flight);
                if since_pause >= 256 * 1024 {
                    since_pause = 0;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            RuntimeEventKind::StdErr(err) => {
                panic!("unexpected stderr: {}", String::from_utf8_lossy(bytes(err)))
            }
            RuntimeEventKind::Finished { return_code, .. } => finished = Some(*return_code),
            _ => {}
        }
    }

    assert_eq!(finished, Some(0));
    assert_eq!(received, TOTAL);
    assert!(
        max_in_flight <= IN_FLIGHT_LIMIT,
        "{} MiB were in flight between the command and the reader",
        max_in_flight / MIB
    );
}

/// Many small events in a burst, with the reader attached from the start: the
/// stream must neither end nor report an error, and nothing may be lost.
async fn burst_of_events_keeps_stream_open() {
    const LINES: u64 = 300_000;

    let harness = Harness::start("stream-burst").await;
    let batch_id = harness
        .exec(vec![
            sh("sleep 1", stream_capture(CaptureFormat::Str)),
            sh(
                &format!("seq 1 {LINES}"),
                stream_capture(CaptureFormat::Str),
            ),
        ])
        .await;
    let mut rx = harness.open_stream(&batch_id);

    let events = read_until_finished(&mut rx, 1).await;
    assert_eq!(return_code(&events, 1), Some(0));
    assert_eq!(stdout_of(&events, 1), seq_output(LINES));
    assert!(stderr_of(&events, 1).is_empty());
}

/// A reader that connects after the batch has finished receives the whole
/// batch: every event from `Started` to `Finished`.
async fn late_reader_gets_all_events() {
    let harness = Harness::start("stream-late").await;
    let batch_id = harness
        .exec(vec![
            sh(
                "echo hello; echo oops >&2",
                stream_capture(CaptureFormat::Str),
            ),
            sh("echo world", stream_capture(CaptureFormat::Str)),
        ])
        .await;
    harness
        .wait_for_batch(&batch_id, Duration::from_secs(30))
        .await;

    let mut rx = harness.open_stream(&batch_id);
    let mut events = Vec::new();
    loop {
        let event = next_event(&mut rx, Duration::from_secs(5)).await;
        let done = event.index == 1 && matches!(event.kind, RuntimeEventKind::Finished { .. });
        events.push(event);
        if done {
            break;
        }
    }

    let kinds = kinds(&events);
    assert_eq!(kinds.first().map(String::as_str), Some("started 0"));
    assert_eq!(stdout_of(&events, 0), b"hello\n");
    assert_eq!(stderr_of(&events, 0), b"oops\n");
    assert_eq!(stdout_of(&events, 1), b"world\n");
    assert_eq!(return_code(&events, 0), Some(0));
    assert_eq!(return_code(&events, 1), Some(0));
    let started_1 = kinds.iter().position(|k| k == "started 1").unwrap();
    let finished_0 = kinds.iter().position(|k| k == "finished 0").unwrap();
    assert!(finished_0 < started_1, "events out of order: {:?}", kinds);
}

/// A reader that connects a moment after a fast command started, as an SDK
/// does after `exec`, gets the whole output even though it is larger than
/// what the ExeUnit buffers: the command waits for the reader.
async fn late_reader_within_grace_loses_nothing() {
    const LINES: u64 = 8_000_000; // about 62 MiB

    let harness = Harness::start("stream-late-large").await;
    let batch_id = harness
        .exec(vec![sh(
            &format!("seq 1 {LINES}"),
            stream_capture(CaptureFormat::Str),
        )])
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let mut rx = harness.open_stream(&batch_id);
    let events = read_until_finished(&mut rx, 0).await;
    assert_eq!(
        kinds(&events).first().map(String::as_str),
        Some("started 0")
    );
    assert_eq!(return_code(&events, 0), Some(0));
    assert!(stderr_of(&events, 0).is_empty());
    assert!(
        stdout_of(&events, 0) == seq_output(LINES),
        "output incomplete"
    );
}

/// A requestor that polls `GetExecBatchResults` instead of streaming is not
/// slowed down by the stream and gets the captured output as before (the
/// first 4 MiB in stream mode). A stream opened afterwards says explicitly
/// that output was dropped.
async fn polling_requestor_not_held_back() {
    const LINES: u64 = 3_000_000; // about 20 MiB

    let harness = Harness::start("stream-polling").await;
    let batch_id = harness
        .exec(vec![sh(
            &format!("seq 1 {LINES}"),
            stream_capture(CaptureFormat::Str),
        )])
        .await;

    let started = Instant::now();
    let results = harness
        .poll_results(&batch_id, Duration::from_secs(60))
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "a polling requestor waited {:?}",
        started.elapsed()
    );
    let result = results.last().unwrap();
    assert!(result.is_batch_finished);
    assert_eq!(result.result, CommandResult::Ok);
    let expected = seq_output(LINES);
    match &result.stdout {
        Some(CommandOutput::Str(stdout)) => {
            assert_eq!(stdout.len(), 4 * MIB as usize);
            assert!(expected.starts_with(stdout.as_bytes()));
        }
        other => panic!("unexpected captured stdout: {:?}", other),
    }

    // Nothing was retained for a stream nobody was expected to open: a late
    // reader gets the events and a notice instead of the output.
    let mut rx = harness.open_stream(&batch_id);
    let events = read_until_finished(&mut rx, 0).await;
    let received = stdout_of(&events, 0);
    assert!(expected.starts_with(&received));
    let notice = String::from_utf8(stderr_of(&events, 0)).unwrap();
    let dropped = (expected.len() - received.len()).to_string();
    assert!(
        notice.contains("dropped") && notice.contains(&dropped),
        "no notice of {} dropped bytes in {:?}",
        dropped,
        notice
    );
}

/// Nobody streams and nobody polls: the command is held back only for a
/// limited time, then finishes. A reader that connects afterwards gets the
/// buffered beginning of the output, an explicit notice of what was dropped
/// and `Finished`.
async fn no_reader_does_not_hang_and_gap_is_reported() {
    const LINES: u64 = 2_000_000; // about 14 MiB

    let harness = Harness::start("stream-no-reader").await;
    let batch_id = harness
        .exec(vec![sh(
            &format!("seq 1 {LINES}"),
            stream_capture(CaptureFormat::Str),
        )])
        .await;
    harness
        .wait_for_batch(&batch_id, READER_GRACE_WITH_MARGIN)
        .await;

    let mut rx = harness.open_stream(&batch_id);
    let events = read_until_finished(&mut rx, 0).await;
    assert_eq!(
        kinds(&events).first().map(String::as_str),
        Some("started 0")
    );
    assert_eq!(return_code(&events, 0), Some(0));

    let expected = seq_output(LINES);
    let received = stdout_of(&events, 0);
    assert!(!received.is_empty(), "the buffered beginning is missing");
    assert!(
        expected.starts_with(&received),
        "buffered output is not a prefix"
    );
    let notice = String::from_utf8(stderr_of(&events, 0)).unwrap();
    let dropped = (expected.len() - received.len()).to_string();
    assert!(
        notice.contains("dropped") && notice.contains(&dropped),
        "no notice of {} dropped bytes in {:?}",
        dropped,
        notice
    );
}

/// Events of each command come between its `Started` and `Finished`, commands
/// in order, stdout and stderr each in order.
async fn events_are_ordered_and_complete() {
    let harness = Harness::start("stream-order").await;
    let batch_id = harness
        .exec(vec![
            sh(
                "for i in 1 2 3 4 5; do echo out$i; echo err$i >&2; done",
                stream_capture(CaptureFormat::Str),
            ),
            sh("echo second", stream_capture(CaptureFormat::Bin)),
        ])
        .await;
    let mut rx = harness.open_stream(&batch_id);
    let events = read_until_finished(&mut rx, 1).await;

    let kinds = kinds(&events);
    assert_eq!(kinds.first().map(String::as_str), Some("started 0"));
    let finished_0 = kinds.iter().position(|k| k == "finished 0").unwrap();
    let started_1 = kinds.iter().position(|k| k == "started 1").unwrap();
    assert!(finished_0 < started_1, "{:?}", kinds);
    assert!(
        kinds[..finished_0].iter().all(|k| k.ends_with(" 0")),
        "{:?}",
        kinds
    );
    assert!(
        kinds[started_1..].iter().all(|k| k.ends_with(" 1")),
        "{:?}",
        kinds
    );

    assert_eq!(stdout_of(&events, 0), b"out1\nout2\nout3\nout4\nout5\n");
    assert_eq!(stderr_of(&events, 0), b"err1\nerr2\nerr3\nerr4\nerr5\n");
    assert_eq!(stdout_of(&events, 1), b"second\n");
    assert!(events.iter().any(|e| matches!(
        &e.kind,
        RuntimeEventKind::StdOut(CommandOutput::Bin(_)) if e.index == 1
    )));
}

/// `Finished` arrives for a failing command, and the batch stops there.
async fn finished_arrives_for_failed_command() {
    let harness = Harness::start("stream-failed").await;
    let batch_id = harness
        .exec(vec![
            sh("echo before; exit 3", stream_capture(CaptureFormat::Str)),
            sh("echo never", stream_capture(CaptureFormat::Str)),
        ])
        .await;
    let mut rx = harness.open_stream(&batch_id);
    let events = read_until_finished(&mut rx, 0).await;
    assert_eq!(return_code(&events, 0), Some(3));
    assert_eq!(stdout_of(&events, 0), b"before\n");

    // Nothing of command 1 follows.
    let more = tokio::time::timeout(Duration::from_millis(500), rx.next()).await;
    assert!(more.is_err(), "unexpected event after the failed command");
}

/// A batch whose reader has stopped reading still ends when it is terminated:
/// the command is not stuck behind the full stream, and `Finished` reaches
/// the reader once it reads again.
async fn terminate_with_stalled_reader_finishes_batch() {
    let harness = Harness::start("stream-terminate").await;
    let batch_id = harness
        .exec(vec![sh(
            "head -c 268435456 /dev/zero",
            stream_capture(CaptureFormat::Bin),
        )])
        .await;
    let mut rx = harness.open_stream(&batch_id);
    tokio::time::sleep(Duration::from_secs(1)).await;

    harness.exec(vec![ExeScriptCommand::Terminate {}]).await;
    let results = harness
        .wait_for_batch(&batch_id, Duration::from_secs(20))
        .await;
    assert_eq!(results.last().unwrap().result, CommandResult::Error);

    let mut finished = false;
    while !finished {
        let event = next_event(&mut rx, Duration::from_secs(30)).await;
        finished = matches!(event.kind, RuntimeEventKind::Finished { .. });
    }
}

/// Set in the child process that runs a single test.
const TEST_CHILD: &str = "YA_EXE_UNIT_OUTPUT_STREAM_TEST_CHILD";

/// Runs a test in an actix system of its own, in a child process with a
/// process group of its own, one test at a time.
///
/// Stopping a runtime kills every process in the group of its commands but
/// their ancestors. Run in place, that would be the group of the test binary,
/// shared with cargo and whatever else is in it, such as a pipe to `tail` or
/// the CI shell's other jobs.
fn run<F: Future<Output = ()>>(name: &str, test: impl FnOnce() -> F) {
    if std::env::var_os(TEST_CHILD).is_some() {
        actix_rt::System::new().block_on(test());
        return;
    }

    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let output = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(TEST_CHILD, "1")
        .process_group(0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "{name}: {}", output.status);
    assert!(stdout.contains(" 1 passed;"), "{} did not run", name);
}

macro_rules! tests {
    ($($test:ident),* $(,)?) => {
        mod tests {
            $(
                #[test]
                fn $test() {
                    super::run(concat!("tests::", stringify!($test)), super::$test);
                }
            )*
        }
    };
}

tests!(
    large_output_slow_reader_bounded_and_complete,
    burst_of_events_keeps_stream_open,
    late_reader_gets_all_events,
    late_reader_within_grace_loses_nothing,
    polling_requestor_not_held_back,
    no_reader_does_not_hang_and_gap_is_reported,
    events_are_ordered_and_complete,
    finished_arrives_for_failed_command,
    terminate_with_stalled_reader_finishes_batch,
);

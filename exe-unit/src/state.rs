use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use futures::channel::oneshot;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use ya_client_model::activity::activity_state::{State, StatePair};
use ya_client_model::activity::exe_script_command::Network;
use ya_client_model::activity::*;
use ya_core_model::activity::Exec;
use ya_utils_networking::vpn::common::{to_ip, to_net};
use ya_utils_networking::vpn::Error as NetError;

use crate::error::Error;
use crate::manifest::ManifestContext;
use crate::notify::Notify;
use crate::output::stream::OutputStream;
use crate::output::CapturedOutput;
use crate::runtime::RuntimeMode;

fn invalid_state_err_msg(state_pair: &StatePair) -> String {
    match state_pair {
        StatePair(State::Initialized, None) => {
            "Activity is initialized - deploy() command is expected now".to_string()
        }
        StatePair(State::Deployed, None) => {
            "Activity is deployed - start() command is expected now".to_string()
        }
        StatePair(State::Ready, None) => {
            "Cannot send command after a successful start()".to_string()
        }
        _ => format!(
            "This command is not allowed when activity is in the {:?} state",
            state_pair.0
        ),
    }
}

#[derive(Error, Debug, Serialize)]
pub enum StateError {
    #[error("Busy: {0:?}")]
    Busy(StatePair),
    #[error("{}", invalid_state_err_msg(.0))]
    InvalidState(StatePair),
    #[error("Unexpected state: {current:?}, expected {expected:?}")]
    UnexpectedState {
        current: StatePair,
        expected: StatePair,
    },
}

#[derive(Debug, Default)]
pub struct Supervision {
    pub hardware: bool,
    pub image: bool,
    pub manifest: ManifestContext,
}

#[derive(Default)]
pub(crate) struct ExeUnitState {
    pub inner: StatePair,
    pub last_batch: Option<String>,
    pub batches: HashMap<String, Batch>,
}

impl ExeUnitState {
    pub fn start_batch(&mut self, script: Exec, control: oneshot::Sender<()>) {
        let batch_id = script.batch_id.clone();
        self.batches.insert(batch_id, Batch::new(script, control));
    }

    pub fn report(&self) -> ExeUnitReport {
        let mut report = ExeUnitReport::new();
        self.batches.values().for_each(|batch| {
            let total = batch.total();
            let done = batch.done();
            match done == total {
                true => report.batches_done += 1,
                false => report.batches_pending += 1,
            }
            report.cmds_done += done;
            report.cmds_pending += total - done;
        });
        report
    }
}

pub(crate) struct Batch {
    pub exec: Exec,
    pub results: Vec<CommandState>,
    pub control: Option<oneshot::Sender<()>>,
    pub notifier: Notify<usize>,
    pub stream: OutputStream,
}

impl Batch {
    pub fn new(exec: Exec, control: oneshot::Sender<()>) -> Self {
        let stderr_formats = exec.exe_script.iter().map(stderr_format).collect();
        let stream = OutputStream::new(exec.batch_id.clone(), stderr_formats);
        Batch {
            exec,
            results: Default::default(),
            control: Some(control),
            notifier: Default::default(),
            stream,
        }
    }

    pub fn total(&self) -> usize {
        self.exec.exe_script.len()
    }

    pub fn done(&self) -> usize {
        self.results
            .iter()
            .take_while(|r| r.result.is_some())
            .count()
    }
}

impl Batch {
    pub fn handle_event(&mut self, event: RuntimeEvent) -> Result<(), Error> {
        let idx = event.index;
        match &event.kind {
            RuntimeEventKind::Started { command: _ } => {
                self.state(idx)?;
                self.stream.push(event);
            }
            RuntimeEventKind::Finished {
                return_code,
                message,
            } => {
                let state = self.state(idx)?;
                state.date = Utc::now();
                state.message = message.clone();
                state.result = Some(match return_code {
                    0 => CommandResult::Ok,
                    _ => CommandResult::Error,
                });
                // A character split at the very end of the output.
                let rest = [
                    state
                        .stdout
                        .flush()
                        .filter(|_| state.stdout.stream)
                        .map(RuntimeEventKind::StdOut),
                    state
                        .stderr
                        .flush()
                        .filter(|_| state.stderr.stream)
                        .map(RuntimeEventKind::StdErr),
                ];
                self.notifier.notify(idx);
                for kind in IntoIterator::into_iter(rest).flatten() {
                    let batch_id = event.batch_id.clone();
                    self.stream.push(RuntimeEvent::new(batch_id, idx, kind));
                }
                self.stream.push(event);
            }
            RuntimeEventKind::StdOut(out) => {
                let state = self.state(idx)?;
                let output = state.stdout.write(output_bytes(out));
                if let Some(output) = output.filter(|_| state.stdout.stream) {
                    self.stream.push(RuntimeEvent {
                        kind: RuntimeEventKind::StdOut(output),
                        ..event
                    });
                }
            }
            RuntimeEventKind::StdErr(out) => {
                let state = self.state(idx)?;
                let output = state.stderr.write(output_bytes(out));
                if let Some(output) = output.filter(|_| state.stderr.stream) {
                    self.stream.push(RuntimeEvent {
                        kind: RuntimeEventKind::StdErr(output),
                        ..event
                    });
                }
            }
            RuntimeEventKind::Progress(_) => self.stream.push(event),
        }
        Ok(())
    }
}

impl Batch {
    pub fn running_command(&self) -> Option<ExeScriptCommandState> {
        let result = self
            .results
            .iter()
            .enumerate()
            .find(|(_, s)| s.result.is_none())
            .map(|(i, s)| (i, s.message.clone()));

        match result {
            Some((idx, msg)) => self.exec.exe_script.get(idx).map(|c| {
                let mut state = ExeScriptCommandState::from(c.clone());
                state.progress = msg;
                state
            }),
            _ => None,
        }
    }

    pub fn results(&self, cmd_idx: Option<usize>) -> Vec<ExeScriptCommandResult> {
        let last_idx = cmd_idx.unwrap_or(self.exec.exe_script.len() - 1);
        self.results
            .iter()
            .enumerate()
            .take_while(|(idx, s)| *idx <= last_idx && s.result.is_some())
            .map(|(idx, s)| {
                let result = s.result.unwrap();
                let output = cmd_idx.as_ref().map(|i| *i == idx).unwrap_or(true);
                ExeScriptCommandResult {
                    index: idx as u32,
                    result,
                    stdout: if output { s.stdout.output() } else { None },
                    stderr: if output { s.stderr.output() } else { None },
                    message: s.message.clone(),
                    is_batch_finished: idx == last_idx || result == CommandResult::Error,
                    event_date: s.date,
                }
            })
            .collect::<Vec<_>>()
    }

    #[inline]
    fn state(&mut self, idx: usize) -> Result<&mut CommandState, Error> {
        let exe_script = &self.exec.exe_script;
        let available = self.results.len();

        if idx >= exe_script.len() {
            return Err(Error::runtime(format!("unknown command index: {}", idx)));
        } else if idx >= available {
            let iter = exe_script
                .iter()
                .skip(available)
                .take(idx - available + 1)
                .map(|cmd| match cmd {
                    ExeScriptCommand::Run { capture, .. } => CommandState::from(capture),
                    _ => CommandState::all(),
                });
            self.results.extend(iter);
        }
        Ok(self.results.get_mut(idx).unwrap())
    }
}

pub(crate) struct CommandState {
    pub result: Option<CommandResult>,
    pub stdout: CapturedOutput,
    pub stderr: CapturedOutput,
    pub message: Option<String>,
    pub date: DateTime<Utc>,
}

impl CommandState {
    fn new(stdout: CapturedOutput, stderr: CapturedOutput) -> Self {
        CommandState {
            result: None,
            stdout,
            stderr,
            message: None,
            date: Utc::now(),
        }
    }

    pub fn all() -> Self {
        Self::new(CapturedOutput::all(), CapturedOutput::all())
    }

    pub fn discard() -> Self {
        Self::new(CapturedOutput::discard(), CapturedOutput::discard())
    }

    #[allow(dead_code)]
    pub fn repr(&self) -> CommandStateRepr {
        CommandStateRepr {
            result: self.result,
            stdout: self.stdout.output_string(),
            stderr: self.stderr.output_string(),
            message: self.message.clone(),
        }
    }
}

impl<'c> From<&'c Option<Capture>> for CommandState {
    fn from(capture: &'c Option<Capture>) -> Self {
        capture
            .as_ref()
            .map(CommandState::from)
            .unwrap_or_else(CommandState::discard)
    }
}

impl<'c> From<&'c Capture> for CommandState {
    fn from(capture: &'c Capture) -> Self {
        Self::new(capture.stdout.clone().into(), capture.stderr.clone().into())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandStateRepr {
    pub result: Option<CommandResult>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub message: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Default)]
pub(crate) struct ExeUnitReport {
    batches_done: usize,
    batches_pending: usize,
    cmds_done: usize,
    cmds_pending: usize,
}

impl ExeUnitReport {
    pub fn new() -> Self {
        Default::default()
    }
}

impl std::fmt::Display for ExeUnitReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&serde_json::to_string(self).unwrap())
    }
}

/// Capture format of a command's stderr.
fn stderr_format(command: &ExeScriptCommand) -> CaptureFormat {
    let mode = match command {
        ExeScriptCommand::Run {
            capture: Some(capture),
            ..
        } => capture.stderr.as_ref(),
        _ => None,
    };
    match mode {
        Some(CaptureMode::AtEnd { format, .. }) | Some(CaptureMode::Stream { format, .. }) => {
            format.clone().unwrap_or_default()
        }
        None => CaptureFormat::default(),
    }
}

fn output_bytes(output: &CommandOutput) -> &[u8] {
    match output {
        CommandOutput::Bin(vec) => vec.as_slice(),
        CommandOutput::Str(string) => string.as_bytes(),
    }
}

#[derive(Clone, Default)]
pub(crate) struct Deployment {
    pub runtime_mode: RuntimeMode,
    pub task_package: Option<PathBuf>,
    pub networks: HashMap<String, DeploymentNetwork>,
    pub hosts: HashMap<String, String>,
}

#[derive(Clone, Debug)]
pub(crate) struct DeploymentNetwork {
    pub network: IpNet,
    pub node_ip: IpAddr,
    pub gateway: Option<IpAddr>,
    pub nodes: HashMap<IpAddr, String>,
}

impl Deployment {
    pub fn networking(&self) -> bool {
        !self.networks.is_empty()
    }

    pub fn extend_networks(&mut self, networks: Vec<Network>) -> Result<(), Error> {
        let networks = networks
            .into_iter()
            .map(|net| {
                let id = net.id.clone();
                let network = to_net(&net.ip, net.mask)?;
                let node_ip = IpAddr::from_str(&net.node_ip)?;
                let nodes = Self::map_nodes(net.nodes)?;
                let gateway = net.gateway.map(|ip| IpAddr::from_str(&ip)).transpose()?;
                Ok((
                    id,
                    DeploymentNetwork {
                        network,
                        node_ip,
                        nodes,
                        gateway,
                    },
                ))
            })
            .collect::<Result<Vec<_>, NetError>>()?;
        self.networks.extend(networks);
        Ok(())
    }

    pub fn map_nodes(nodes: HashMap<String, String>) -> Result<HashMap<IpAddr, String>, NetError> {
        nodes
            .into_iter()
            .map(|(ip, id)| to_ip(ip.as_ref()).map(|ip| (ip, id)))
            .collect()
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use futures::StreamExt;
    use std::time::Duration;

    fn batch() -> Batch {
        let capture = Capture {
            stdout: Some(CaptureMode::Stream {
                limit: None,
                format: Some(CaptureFormat::Bin),
            }),
            stderr: None,
        };
        let exec = Exec {
            activity_id: "activity".to_string(),
            batch_id: "batch".to_string(),
            exe_script: vec![ExeScriptCommand::Run {
                entry_point: "/bin/true".to_string(),
                args: vec![],
                capture: Some(capture),
            }],
            timeout: None,
        };
        Batch::new(exec, oneshot::channel().0)
    }

    fn stdout(i: usize) -> RuntimeEvent {
        RuntimeEvent::stdout("batch".to_string(), 0, CommandOutput::Bin(vec![i as u8; 8]))
    }

    /// A burst of events handled before the forwarding task gets to run must
    /// neither end the stream nor lose events.
    #[actix_rt::test]
    async fn burst_does_not_end_stream() {
        let mut batch = batch();
        let mut rx = batch.stream.reader();
        for i in 0..200 {
            batch.handle_event(stdout(i)).unwrap();
        }
        let mut received = Vec::new();
        while received.len() < 200 * 8 {
            let event = tokio::time::timeout(Duration::from_secs(5), rx.next())
                .await
                .expect("stream stalled")
                .expect("stream ended");
            match event.kind {
                RuntimeEventKind::StdOut(CommandOutput::Bin(bytes)) => received.extend(bytes),
                other => panic!("unexpected event: {:?}", other),
            }
        }
        let expected: Vec<u8> = (0..200).flat_map(|i| vec![i as u8; 8]).collect();
        assert_eq!(received, expected);
    }

    /// Events of the batch handled before anybody opened the stream are
    /// delivered to the first reader.
    #[actix_rt::test]
    async fn events_before_reader_are_replayed() {
        let mut batch = batch();
        let command = batch.exec.exe_script[0].clone();
        batch
            .handle_event(RuntimeEvent::started("batch".to_string(), 0, command))
            .unwrap();
        batch.handle_event(stdout(1)).unwrap();
        batch
            .handle_event(RuntimeEvent::finished("batch".to_string(), 0, 0, None))
            .unwrap();

        let mut rx = batch.stream.reader();
        for expected in ["started", "stdout", "finished"] {
            let event = tokio::time::timeout(Duration::from_secs(1), rx.next())
                .await
                .unwrap_or_else(|_| panic!("{} event was not delivered", expected))
                .unwrap();
            let kind = serde_json::to_value(&event.kind).unwrap();
            assert!(
                kind.get(expected).is_some(),
                "expected {}: {}",
                expected,
                kind
            );
        }
    }
}

//! A runtime linked into the supervisor's executable.
//!
//! [`RuntimeProcess`](super::process::RuntimeProcess) normally runs the
//! runtime binary as a child process: once per command, or as a service
//! spoken to over its stdin and stdout. A [`LinkedRuntime`] takes the place
//! of that binary in the same process. It receives the command line the
//! binary would get, without the binary's path, so the runtime parses it as
//! it would its own, and everything else in `RuntimeProcess` stays the same.

use std::ffi::OsString;
use std::path::PathBuf;

use futures::future::LocalBoxFuture;
use ya_runtime_api::server::RuntimeHandler;

pub use super::process::ProcessService;

/// What a command of a linked runtime left: the exit code, standard output
/// and standard error a runtime binary would have.
#[derive(Clone, Debug, Default)]
pub struct LinkedOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl LinkedOutput {
    pub fn success(&self) -> bool {
        self.code == 0
    }
}

/// A runtime linked into the supervisor's executable; see the module
/// documentation.
pub trait LinkedRuntime {
    /// Runs a command to its end, as a run of the runtime binary with `args`
    /// would: `deploy`, `offer-template`, `test`, or any command of a
    /// process-per-command runtime. `work_dir` is the directory the binary
    /// would run in.
    fn command(
        &self,
        work_dir: Option<PathBuf>,
        args: Vec<OsString>,
    ) -> LocalBoxFuture<'static, anyhow::Result<LinkedOutput>>;

    /// Starts the runtime as a service (`args` hold the `start` command and
    /// its arguments), as `ya_runtime_api::server::spawn` does with the
    /// binary. Process and runtime events go to `handler`. The service
    /// answers its requests in order; its `hello` only after the runtime has
    /// started.
    fn start(
        &self,
        work_dir: PathBuf,
        args: Vec<OsString>,
        handler: Box<dyn RuntimeHandler + Send + Sync>,
    ) -> LocalBoxFuture<'static, anyhow::Result<ProcessService>>;
}

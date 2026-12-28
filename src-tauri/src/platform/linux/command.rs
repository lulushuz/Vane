use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxCommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxCommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinuxCommandRunError {
    #[error("spawn failed: {0}")]
    Spawn(String),
    #[error("stdin write failed: {0}")]
    StdinWrite(String),
    #[error("wait failed: {0}")]
    Wait(String),
}

pub trait LinuxCommandRunner: Send + Sync {
    fn run(&self, command: &LinuxCommandSpec) -> Result<LinuxCommandOutput, LinuxCommandRunError>;
}

#[derive(Default)]
pub struct SystemLinuxCommandRunner;

impl LinuxCommandRunner for SystemLinuxCommandRunner {
    fn run(&self, command: &LinuxCommandSpec) -> Result<LinuxCommandOutput, LinuxCommandRunError> {
        #[cfg(unix)]
        let is_root = unsafe { libc::geteuid() == 0 };
        #[cfg(not(unix))]
        let is_root = false;

        let is_helper = command.program == crate::platform::linux::helper::VANE_NET_HELPER_PATH;
        let requires_elevation = !is_root
            && (is_helper
                || matches!(
                    command.program.as_str(),
                    "nft" | "iptables" | "ip6tables" | "sysctl"
                ));
        let resolved_program = if is_helper {
            command.program.clone()
        } else if matches!(
            command.program.as_str(),
            "nft" | "iptables" | "ip6tables" | "sysctl"
        ) {
            [
                format!("/usr/sbin/{}", command.program),
                format!("/sbin/{}", command.program),
                format!("/usr/bin/{}", command.program),
            ]
            .into_iter()
            .find(|candidate| std::path::Path::new(candidate).exists())
            .unwrap_or_else(|| command.program.clone())
        } else {
            command.program.clone()
        };
        let mut process = if requires_elevation {
            let pkexec_bin = ["/usr/bin/pkexec", "/bin/pkexec"]
                .into_iter()
                .find(|candidate| std::path::Path::new(candidate).exists())
                .unwrap_or("pkexec");
            let mut cmd = Command::new(pkexec_bin);
            cmd.arg(&resolved_program).args(&command.args);
            cmd
        } else {
            let mut cmd = Command::new(&resolved_program);
            cmd.args(&command.args);
            cmd
        };
        process.stdout(Stdio::piped()).stderr(Stdio::piped());
        if command.stdin.is_some() {
            process.stdin(Stdio::piped());
        } else {
            process.stdin(Stdio::null());
        }

        let mut child = process
            .spawn()
            .map_err(|error| LinuxCommandRunError::Spawn(error.to_string()))?;

        // Stream stdin on a scoped thread while draining stdout/stderr so payloads >64 KiB cannot deadlock.
        let (write_result, output_result) = if let Some(payload) = command.stdin.as_deref() {
            let mut stdin = child.stdin.take();
            std::thread::scope(|scope| {
                let writer = scope.spawn(move || -> Result<(), LinuxCommandRunError> {
                    let mut pipe = stdin.take().ok_or_else(|| {
                        LinuxCommandRunError::StdinWrite("stdin pipe was unavailable".into())
                    })?;
                    pipe.write_all(payload)
                        .map_err(|error| LinuxCommandRunError::StdinWrite(error.to_string()))
                });
                let output = child
                    .wait_with_output()
                    .map_err(|error| LinuxCommandRunError::Wait(error.to_string()));
                let write_res = writer.join().unwrap_or_else(|_| {
                    Err(LinuxCommandRunError::StdinWrite(
                        "stdin writer thread panicked".into(),
                    ))
                });
                (write_res, output)
            })
        } else {
            (
                Ok(()),
                child
                    .wait_with_output()
                    .map_err(|error| LinuxCommandRunError::Wait(error.to_string())),
            )
        };

        let output = output_result?;
        if let Err(error) = write_result {
            if output.status.success() {
                return Err(error);
            }
        }
        Ok(LinuxCommandOutput {
            exit_code: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    pub struct FakeLinuxCommandRunner {
        outcomes: Mutex<VecDeque<Result<LinuxCommandOutput, LinuxCommandRunError>>>,
        commands: Mutex<Vec<LinuxCommandSpec>>,
    }

    impl FakeLinuxCommandRunner {
        pub fn new(outcomes: Vec<Result<LinuxCommandOutput, LinuxCommandRunError>>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                commands: Mutex::new(Vec::new()),
            }
        }

        pub fn success(count: usize) -> Self {
            Self::new(
                (0..count)
                    .map(|_| {
                        Ok(LinuxCommandOutput {
                            exit_code: Some(0),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        })
                    })
                    .collect(),
            )
        }

        pub fn commands(&self) -> Vec<LinuxCommandSpec> {
            self.commands.lock().unwrap().clone()
        }
    }

    impl LinuxCommandRunner for FakeLinuxCommandRunner {
        fn run(
            &self,
            command: &LinuxCommandSpec,
        ) -> Result<LinuxCommandOutput, LinuxCommandRunError> {
            self.commands.lock().unwrap().push(command.clone());
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| panic!("No fake outcome for command: {command:?}"))
        }
    }
}

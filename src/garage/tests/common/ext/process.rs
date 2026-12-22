use std::io::Read;
use std::process;
use std::thread;
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

pub trait CommandExt {
	fn quiet(&mut self) -> &mut Self;

	/// `output()` that kills the child and panics after `COMMAND_TIMEOUT`.
	fn timed_output(&mut self, msg: &str) -> process::Output;
	fn expect_success_status(&mut self, msg: &str) -> process::ExitStatus;
	fn expect_success_output(&mut self, msg: &str) -> process::Output;
}

impl CommandExt for process::Command {
	fn quiet(&mut self) -> &mut Self {
		self.stdout(process::Stdio::null())
			.stderr(process::Stdio::null())
	}

	fn timed_output(&mut self, msg: &str) -> process::Output {
		// Like `output()`, but callers that asked for `quiet()` still get pipes
		let mut child = self
			.stdout(process::Stdio::piped())
			.stderr(process::Stdio::piped())
			.spawn()
			.expect(msg);
		let drain = |mut r: Box<dyn Read + Send>| {
			thread::spawn(move || {
				let mut buf = Vec::new();
				let _ = r.read_to_end(&mut buf);
				buf
			})
		};
		let stdout = drain(Box::new(child.stdout.take().unwrap()));
		let stderr = drain(Box::new(child.stderr.take().unwrap()));
		let deadline = Instant::now() + COMMAND_TIMEOUT;
		let status = loop {
			if let Some(status) = child.try_wait().expect(msg) {
				break status;
			}
			if Instant::now() >= deadline {
				let _ = child.kill();
				let _ = child.wait();
				panic!("{}: command {:?} timed out", msg, self);
			}
			thread::sleep(Duration::from_millis(10));
		};
		process::Output {
			status,
			stdout: stdout.join().unwrap(),
			stderr: stderr.join().unwrap(),
		}
	}

	fn expect_success_status(&mut self, msg: &str) -> process::ExitStatus {
		self.expect_success_output(msg).status
	}
	fn expect_success_output(&mut self, msg: &str) -> process::Output {
		let output = self.timed_output(msg);
		if !output.status.success() {
			panic!(
				"{}: command {:?} exited with error {:?}\nSTDOUT: {}\nSTDERR: {}",
				msg,
				self,
				output.status.code(),
				String::from_utf8_lossy(&output.stdout),
				String::from_utf8_lossy(&output.stderr)
			);
		}
		output
	}
}

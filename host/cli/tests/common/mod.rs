//! A real `ntfy serve` on a free local port, for tests.

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use wristauth_pam::ntfy;

pub struct Server {
    child: Child,
    dir: PathBuf,
    base: String,
}

impl Server {
    pub fn start(name: &str) -> Self {
        let port = free_port();
        let dir =
            std::env::temp_dir().join(format!("wristauth-ntfy-cli-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let base = format!("http://127.0.0.1:{port}");
        let mut child = Command::new("ntfy")
            .args(["serve", "--config", "/dev/null"])
            .args(["--listen-http", &format!("127.0.0.1:{port}")])
            .args(["--base-url", &base])
            .arg("--cache-file")
            .arg(dir.join("cache.db"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("ntfy must be on PATH");
        let agent = ntfy::agent();
        let give_up = Instant::now() + Duration::from_secs(15);

        while agent.get(format!("{base}/v1/health")).call().is_err() {
            assert!(child.try_wait().unwrap().is_none(), "ntfy exited early");
            assert!(Instant::now() < give_up, "ntfy did not become healthy");

            thread::sleep(Duration::from_millis(50));
        }

        Self { child, dir, base }
    }

    pub fn url(&self, topic: &str) -> String {
        format!("{}/{topic}", self.base)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

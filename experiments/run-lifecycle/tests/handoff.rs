//! Explicit opt-in. Commands use an empty HOME, local Docker and synthetic text only.
#![cfg(unix)]
use hourglass_run_lifecycle::{Coordinator, Error};
use opendal::{
    services::{Fs, S3},
    Operator,
};
use serde_json::Value;
use std::{
    env, fs,
    process::{Command, Output},
};
use tempfile::TempDir;

const FILE: &str = "/workspace/handoff.bin";

struct Sandbox {
    home: TempDir,
    instance: Option<String>,
}

impl Sandbox {
    fn local(&self, binary: &str) -> Command {
        let host = env::var("DOCKER_HOST").unwrap_or_else(|_| "unix:///var/run/docker.sock".into());
        assert!(
            host.starts_with("unix:///"),
            "only local Unix sockets are supported"
        );
        let mut cmd = Command::new(binary);
        cmd.current_dir(self.home.path())
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", self.home.path())
            .env("DOCKER_HOST", host);
        cmd
    }

    fn call(&self, action: &str, args: &[&str]) -> Output {
        let mut cmd = self.local("hourglass");
        cmd.args([
            "--no-keychain",
            "sandbox",
            "--format",
            "json",
            "--ledger",
            ":memory:",
            action,
            "--provider",
            "docker",
        ]);
        if let Some(id) = &self.instance {
            cmd.arg(id);
        }
        cmd.args(args).output().expect("installed hourglass CLI")
    }

    fn checked(&self, action: &str, args: &[&str]) -> Value {
        let out = self.call(action, args);
        assert!(
            out.status.success(),
            "{action}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut json: Value = serde_json::from_slice(&out.stdout).unwrap();
        json["data"].take()
    }

    fn create() -> Self {
        let mut guest = Self {
            home: tempfile::tempdir().unwrap(),
            instance: None,
        };
        let cached = guest
            .local("docker")
            .args(["image", "inspect", "--format", "{{.Id}}", "alpine:3.20"])
            .output()
            .unwrap();
        assert!(cached.status.success(), "cache alpine:3.20 locally first");
        let image = String::from_utf8(cached.stdout).unwrap();
        let data = guest.checked("create", &["--egress", "none", "--image", image.trim()]);
        guest.instance = Some(data["provider_instance_id"].as_str().unwrap().to_owned());
        assert_eq!(data["provider_id"], "docker");
        guest
    }

    fn write(&self, bytes: &[u8]) {
        let path = self.home.path().join("input");
        fs::write(&path, bytes).unwrap();
        let ack = self.checked(
            "write-file",
            &["--path", FILE, "--input", path.to_str().unwrap()],
        );
        assert_eq!(ack["bytes_written"], bytes.len());
    }

    fn read(&self) -> Vec<u8> {
        let path = self.home.path().join("output");
        let ack = self.checked(
            "read-file",
            &["--path", FILE, "--output", path.to_str().unwrap()],
        );
        let bytes = fs::read(path).unwrap();
        assert_eq!(ack["bytes_len"], bytes.len());
        bytes
    }

    fn exec(&self, script: &str) {
        let data = self.checked("exec", &["--", "sh", "-c", script]);
        assert_eq!(data["exit_code"], 0, "guest command failed: {data}");
    }

    fn destroy(mut self) {
        assert_eq!(self.checked("destroy", &[])["destroyed"], true);
        self.instance = None;
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Some(id) = &self.instance {
            let cleanup = self
                .local("hourglass")
                .args([
                    "--no-keychain",
                    "sandbox",
                    "--ledger",
                    ":memory:",
                    "destroy",
                    "--provider",
                    "docker",
                    id,
                ])
                .output();
            if !cleanup.is_ok_and(|o| o.status.success()) {
                eprintln!("Check teardown of Docker instance {id}");
            }
        }
    }
}

fn connect(dir: &TempDir) -> Coordinator {
    let objects = match env::var_os("HOURGLASS_TEST_R2_PORT") {
        Some(port) => {
            let port: u16 = port.to_str().unwrap().parse().unwrap();
            opendal::install_default();
            let builder = S3::default()
                .bucket("reviews")
                .endpoint(&format!("http://127.0.0.1:{port}/cdn-cgi/local/r2/s3"))
                .region("auto")
                .access_key_id("local-only")
                .secret_access_key("fixture-only")
                .disable_config_load()
                .disable_ec2_metadata();
            Operator::new(builder).unwrap()
        }
        None => {
            let root = dir.path().join("objects");
            Operator::new(Fs::default().root(root.to_str().unwrap())).unwrap()
        }
    };
    Coordinator::open(&dir.path().join("ledger.db"), objects).unwrap()
}

#[tokio::test]
#[ignore = "requires local Docker, cached alpine:3.20 and hourglass 0.6.0"]
async fn score_review_handoff() {
    let dir = TempDir::new().unwrap();
    let db = connect(&dir);
    let run = db.create(500).unwrap();
    let guest = Sandbox::create();
    let first = guest.instance.clone().unwrap();
    let a = db
        .admit(&run, "voice", &first, "voice-1", 200, 120)
        .unwrap()
        .id;
    guest.write(b"Score: generally available intelligence.\n");
    guest.exec("grep -q 'generally available' handoff.bin && echo 'Review: keep the opening.' > handoff.bin");
    let bytes = guest.read();
    assert_eq!(bytes, b"Review: keep the opening.\n");
    let saved = db.checkpoint(&a, &first, bytes.clone()).await.unwrap();
    db.revoke(&a).unwrap();
    guest.destroy();
    drop(db);

    let db = connect(&dir);
    let guest = Sandbox::create();
    let second = guest.instance.clone().unwrap();
    assert_ne!(first, second);
    let b = db
        .admit(&run, "voice", &second, "voice-2", 300, 120)
        .unwrap()
        .id;
    assert!(matches!(db.resume(&a, &first).await, Err(Error::Denied)));
    guest.exec("test ! -e handoff.bin");
    guest.write(&db.resume(&b, &second).await.unwrap());
    assert_eq!(guest.read(), bytes);
    guest.exec("echo 'Review: add an example.' >> handoff.bin");
    let updated = guest.read();
    assert_eq!(
        updated,
        b"Review: keep the opening.\nReview: add an example.\n"
    );
    db.checkpoint(&b, &second, updated.clone()).await.unwrap();
    assert_eq!(db.resume(&b, &second).await.unwrap(), updated);
    db.close(&run).unwrap();
    guest.destroy();
    println!(
        "restored {} bytes (sha256 {}) in a fresh sandbox, both destroyed",
        saved.size, saved.digest
    );
}

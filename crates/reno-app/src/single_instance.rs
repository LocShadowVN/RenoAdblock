use reno_core::AppPaths;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex};

pub type WakeupReceiver = Arc<Mutex<mpsc::UnboundedReceiver<()>>>;

pub struct SingleInstanceGuard {
    lock_path: PathBuf,
    expected_token: String,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if let Ok(current) = std::fs::read_to_string(&self.lock_path)
            && current.trim() == self.expected_token
        {
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

fn lock_file_path(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join("instance.lock")
}

/// Attempts to wake an already-running RenoAdblock GUI instance.
/// Returns `true` if an existing instance answered and will focus its window.
pub fn try_activate_existing(paths: &AppPaths) -> bool {
    let lock_path = lock_file_path(paths);
    let Ok(raw) = std::fs::read_to_string(&lock_path) else {
        return false;
    };
    let Some((port_str, nonce)) = raw.trim().split_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    if writeln!(stream, "SHOW {nonce}").is_err() {
        return false;
    }
    let _ = stream.flush();
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader.read_line(&mut reply).is_ok() && reply.trim() == "OK"
}

/// Starts a tiny loopback wakeup listener so re-launching RenoAdblock focuses this window
/// instead of spawning a second conflicting instance.
pub fn start_listener(paths: &AppPaths) -> Option<(SingleInstanceGuard, WakeupReceiver)> {
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let port = listener.local_addr().ok()?.port();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let nonce = format!("{}-{nanos}", std::process::id());
    let token = format!("{port}:{nonce}");

    let lock_path = lock_file_path(paths);
    if let Some(parent) = lock_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&lock_path, &token);

    let (tx, rx) = mpsc::unbounded_channel();
    let expected_cmd = format!("SHOW {nonce}");

    std::thread::Builder::new()
        .name("reno-single-instance".into())
        .spawn(move || {
            for incoming in listener.incoming().flatten() {
                let _ = incoming.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = incoming.set_write_timeout(Some(Duration::from_millis(300)));
                let mut stream = incoming;
                let mut line = String::new();
                let mut reader = BufReader::new(&stream);
                if reader.read_line(&mut line).is_ok() && line.trim() == expected_cmd {
                    let _ = stream.write_all(b"OK\n");
                    let _ = stream.flush();
                    if tx.send(()).is_err() {
                        break;
                    }
                }
            }
        })
        .ok()?;

    let guard = SingleInstanceGuard {
        lock_path,
        expected_token: token,
    };
    Some((guard, Arc::new(Mutex::new(rx))))
}

pub async fn wait_next_wakeup(rx: WakeupReceiver) -> bool {
    let mut guard = rx.lock().await;
    guard.recv().await.is_some()
}

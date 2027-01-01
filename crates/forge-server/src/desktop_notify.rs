//! Non-blocking OS desktop notification delivery (Windows, Linux, macOS).
//!
//! Runs delivery on a dedicated background worker thread fed by a bounded
//! channel so slow or absent desktop daemons never block SQLite writes or
//! SSE streaming. Degrades cleanly in headless environments with a single
//! warning.

use std::io;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::service::{Notification, NotifyKind};
use crate::views;

const QUEUE_CAPACITY: usize = 64;
const DEFAULT_DELIVERY_TIMEOUT: Duration = Duration::from_secs(2);
const WAIT_POLL: Duration = Duration::from_millis(25);

/// Outcome of a single OS desktop notification delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    Headless(String),
    Failed(String),
}

/// Pluggable OS delivery backend (allows deterministic tests without a GUI).
pub trait DesktopBackend: Send + Sync + 'static {
    fn deliver(&self, title: &str, body: &str, timeout: Duration) -> DeliveryOutcome;
}

/// Native OS command backend (no admin privileges, no extra crate dependencies).
#[derive(Debug, Default)]
pub struct OsDesktopBackend;

impl DesktopBackend for OsDesktopBackend {
    fn deliver(&self, title: &str, body: &str, timeout: Duration) -> DeliveryOutcome {
        deliver_os_notification(title, body, timeout)
    }
}

struct PendingAlert {
    title: String,
    body: String,
}

/// Non-blocking handle for dispatching OS desktop notifications off the hot path.
pub struct DesktopNotifier {
    enabled: bool,
    sender: Option<SyncSender<PendingAlert>>,
    worker: Option<JoinHandle<()>>,
    warned_headless: Arc<AtomicBool>,
}

impl DesktopNotifier {
    /// Create a disabled notifier (used when `--no-desktop-notify` is passed).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            sender: None,
            worker: None,
            warned_headless: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Start the background desktop notification worker using the OS backend.
    pub fn new(enabled: bool) -> Self {
        if !enabled {
            return Self::disabled();
        }
        Self::with_backend(Arc::new(OsDesktopBackend), DEFAULT_DELIVERY_TIMEOUT)
    }

    /// Start a background desktop notification worker with a custom backend and timeout.
    pub fn with_backend(backend: Arc<dyn DesktopBackend>, timeout: Duration) -> Self {
        let (tx, rx) = mpsc::sync_channel::<PendingAlert>(QUEUE_CAPACITY);
        let warned_headless = Arc::new(AtomicBool::new(false));
        let warned_worker = Arc::clone(&warned_headless);
        let worker = thread::Builder::new()
            .name("sup-desktop-notify".into())
            .spawn(move || {
                let mut headless_disabled = false;
                while let Ok(alert) = rx.recv() {
                    if headless_disabled {
                        continue;
                    }
                    match backend.deliver(&alert.title, &alert.body, timeout) {
                        DeliveryOutcome::Delivered => {}
                        DeliveryOutcome::Headless(reason) => {
                            headless_disabled = true;
                            if !warned_worker.swap(true, Ordering::AcqRel) {
                                eprintln!(
                                    "sup serve: desktop notifications unavailable ({reason}); continuing with SQLite and SSE"
                                );
                            }
                        }
                        DeliveryOutcome::Failed(reason) => {
                            if !warned_worker.swap(true, Ordering::AcqRel) {
                                eprintln!(
                                    "sup serve: desktop notification failed ({reason}); continuing with SQLite and SSE"
                                );
                            }
                        }
                    }
                }
            })
            .ok();
        let enabled = worker.is_some();
        Self {
            enabled,
            sender: enabled.then_some(tx),
            worker,
            warned_headless,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn warned_headless(&self) -> bool {
        self.warned_headless.load(Ordering::Acquire)
    }

    /// Enqueue a notification for asynchronous desktop delivery.
    ///
    /// Never blocks the caller: if the bounded queue is full or disabled,
    /// returns immediately.
    pub fn send(&self, notification: &Notification) {
        let Some(sender) = &self.sender else {
            return;
        };
        let title = match notification.kind {
            NotifyKind::NewIncident => "Supremal: New incident",
            NotifyKind::ChangedBlocker => "Supremal: Blocker changed",
            NotifyKind::NewDecision => "Supremal: New decision",
        };
        let body = sanitize_desktop_text(&views::redact_secrets(&notification.summary));
        match sender.try_send(PendingAlert {
            title: title.to_owned(),
            body,
        }) {
            Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Close the channel and wait for the background worker to drain.
    pub fn shutdown(mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for DesktopNotifier {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Strip control characters and bidi override controls from untrusted text
/// before passing it to OS notification tools.
pub fn sanitize_desktop_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(256));
    for ch in input.chars() {
        if out.len() >= 240 {
            out.push_str("...");
            break;
        }
        if is_bidi_control(ch) {
            continue;
        }
        if ch.is_control() {
            if matches!(ch, '\n' | '\r' | '\t') && !out.ends_with(' ') {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<bool, io::Error> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "desktop notification command timed out",
            ));
        }
        thread::park_timeout(WAIT_POLL);
    }
}

#[cfg(target_os = "linux")]
fn deliver_os_notification(title: &str, body: &str, timeout: Duration) -> DeliveryOutcome {
    let has_session = std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some();
    if !has_session {
        return DeliveryOutcome::Headless("no desktop session environment".to_owned());
    }
    let mut cmd = Command::new("notify-send");
    cmd.args(["--app-name=Supremal", "--", title, body]);
    match run_with_timeout(&mut cmd, timeout) {
        Ok(true) => DeliveryOutcome::Delivered,
        Ok(false) => DeliveryOutcome::Headless("notify-send exited with error".to_owned()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            DeliveryOutcome::Headless("notify-send not installed".to_owned())
        }
        Err(err) => DeliveryOutcome::Failed(err.to_string()),
    }
}

#[cfg(target_os = "macos")]
fn deliver_os_notification(title: &str, body: &str, timeout: Duration) -> DeliveryOutcome {
    let mut cmd = Command::new("osascript");
    cmd.args([
        "-e",
        "on run argv",
        "-e",
        "display notification (item 1 of argv) with title (item 2 of argv)",
        "-e",
        "end run",
        "--",
        body,
        title,
    ]);
    match run_with_timeout(&mut cmd, timeout) {
        Ok(true) => DeliveryOutcome::Delivered,
        Ok(false) => DeliveryOutcome::Headless("osascript exited with error".to_owned()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            DeliveryOutcome::Headless("osascript not available".to_owned())
        }
        Err(err) => DeliveryOutcome::Failed(err.to_string()),
    }
}

#[cfg(target_os = "windows")]
fn deliver_os_notification(title: &str, body: &str, timeout: Duration) -> DeliveryOutcome {
    const SCRIPT: &str = r#"
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastText02"><text id="1"></text><text id="2"></text></binding></visual></toast>')
$nodes = $xml.GetElementsByTagName('text')
$nodes.Item(0).AppendChild($xml.CreateTextNode($env:SUP_NOTIFY_TITLE)) | Out-Null
$nodes.Item(1).AppendChild($xml.CreateTextNode($env:SUP_NOTIFY_BODY)) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Supremal').Show($toast)
"#;
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("SUP_NOTIFY_TITLE", title)
        .env("SUP_NOTIFY_BODY", body);
    match run_with_timeout(&mut cmd, timeout) {
        Ok(true) => DeliveryOutcome::Delivered,
        Ok(false) => DeliveryOutcome::Headless("toast notifier unavailable".to_owned()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            DeliveryOutcome::Headless("powershell not available".to_owned())
        }
        Err(err) => DeliveryOutcome::Failed(err.to_string()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn deliver_os_notification(_title: &str, _body: &str, _timeout: Duration) -> DeliveryOutcome {
    DeliveryOutcome::Headless("unsupported platform".to_owned())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use super::*;

    struct RecordingBackend {
        calls: Mutex<Vec<(String, String)>>,
    }

    impl DesktopBackend for RecordingBackend {
        fn deliver(&self, title: &str, body: &str, _timeout: Duration) -> DeliveryOutcome {
            self.calls
                .lock()
                .unwrap()
                .push((title.to_owned(), body.to_owned()));
            DeliveryOutcome::Delivered
        }
    }

    struct HeadlessBackend {
        attempts: AtomicUsize,
    }

    impl DesktopBackend for HeadlessBackend {
        fn deliver(&self, _title: &str, _body: &str, _timeout: Duration) -> DeliveryOutcome {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            DeliveryOutcome::Headless("no dbus session".to_owned())
        }
    }

    #[test]
    fn desktop_notifier_redacts_secrets_and_strips_controls() {
        let backend = Arc::new(RecordingBackend {
            calls: Mutex::new(Vec::new()),
        });
        let notifier = DesktopNotifier::with_backend(
            Arc::clone(&backend) as Arc<dyn DesktopBackend>,
            Duration::from_millis(500),
        );
        let secret = concat!("ghp_", "1234567890abcdefghijklmnop1234567890");
        notifier.send(&Notification {
            kind: NotifyKind::NewIncident,
            key: "inc:1".into(),
            summary: format!("Main broken\nwith {secret} and \u{202E}evil"),
        });
        notifier.shutdown();

        let calls = backend.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "Supremal: New incident");
        assert!(!calls[0].1.contains("ghp_123456"));
        assert!(!calls[0].1.contains('\u{202E}'));
        assert!(!calls[0].1.contains('\n'));
    }

    #[test]
    fn headless_backend_warns_once_and_stops_retrying() {
        let backend = Arc::new(HeadlessBackend {
            attempts: AtomicUsize::new(0),
        });
        let notifier = DesktopNotifier::with_backend(
            Arc::clone(&backend) as Arc<dyn DesktopBackend>,
            Duration::from_millis(500),
        );
        for i in 0..5 {
            notifier.send(&Notification {
                kind: NotifyKind::NewDecision,
                key: format!("dec:{i}"),
                summary: format!("Decision #{i}"),
            });
        }
        notifier.shutdown();

        assert_eq!(backend.attempts.load(Ordering::Acquire), 1);
    }

    #[test]
    fn disabled_notifier_is_noop() {
        let notifier = DesktopNotifier::disabled();
        assert!(!notifier.is_enabled());
        notifier.send(&Notification {
            kind: NotifyKind::ChangedBlocker,
            key: "blk:1".into(),
            summary: "Blocked on CI".into(),
        });
        notifier.shutdown();
    }
}

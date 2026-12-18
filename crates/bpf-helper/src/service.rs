//! The D-Bus service `io.github.avbel.VaultkeeperBpf` on the system bus (linux-plan.md 4b). The
//! daemon calls it; each method asks polkit about the caller first. Started on demand by the bus,
//! it exits after a minute without calls.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use vk_linux::bpf::{BUS_NAME, OBJECT_PATH, hex};
use zbus::{Connection, Variant, fdo, message::Header, names::UniqueName};

use crate::{system, templates};

const IDLE: Duration = Duration::from_secs(60);

struct Service {
    activity: Arc<Activity>,
}

/// When the last call ended and how many still run: a call waiting on the polkit dialog keeps
/// the service up however long the user takes.
struct Activity {
    last: Mutex<Instant>,
    running: AtomicUsize,
}

impl Activity {
    fn idle_for(&self) -> Option<Duration> {
        if self.running.load(Ordering::SeqCst) > 0 {
            return None;
        }
        Some(
            self.last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed(),
        )
    }
}

/// Counts one call from its start to its end.
struct Busy(Arc<Activity>);

impl Drop for Busy {
    fn drop(&mut self) {
        *self.0.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        self.0.running.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Service {
    fn busy(&self) -> Busy {
        self.activity.running.fetch_add(1, Ordering::SeqCst);
        Busy(Arc::clone(&self.activity))
    }
}

fn failed(failure: &system::Failure) -> fdo::Error {
    fdo::Error::Failed(failure.message.clone())
}

fn sender<'a>(header: &'a Header<'_>) -> fdo::Result<&'a UniqueName<'a>> {
    header
        .sender()
        .ok_or_else(|| fdo::Error::AccessDenied("no sender".to_owned()))
}

/// polkit's verdict for `action` on the calling bus name, letting the agent ask the user.
async fn authorize(
    connection: &Connection,
    sender: &UniqueName<'_>,
    action: &str,
) -> fdo::Result<()> {
    let mut subject: HashMap<&str, Variant<'_>> = HashMap::new();
    subject.insert("name", Variant::from(sender.as_str()));
    let details: HashMap<&str, &str> = HashMap::new();
    let reply = connection
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(("system-bus-name", subject), action, details, 1_u32, ""),
        )
        .await
        .map_err(|error| fdo::Error::Failed(format!("polkit: {error}")))?;
    let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) = reply
        .body()
        .deserialize()
        .map_err(|error| fdo::Error::Failed(format!("polkit reply: {error}")))?;
    if authorized {
        Ok(())
    } else {
        Err(fdo::Error::AccessDenied(format!(
            "not authorized for {action}"
        )))
    }
}

struct Caller {
    uid: u32,
    pid: Option<u32>,
    pidfd: Option<std::os::fd::OwnedFd>,
}

async fn caller(connection: &Connection, sender: &UniqueName<'_>) -> fdo::Result<Caller> {
    let bus = fdo::DBusProxy::new(connection).await?;
    let credentials = bus
        .get_connection_credentials(sender.clone().into())
        .await?;
    let uid = credentials.unix_user_id().ok_or_else(|| {
        fdo::Error::AccessDenied("the bus did not name the caller's user".to_owned())
    })?;
    let pidfd = credentials
        .process_fd()
        .map(|fd| std::os::fd::AsFd::as_fd(fd).try_clone_to_owned())
        .transpose()
        .map_err(|error| fdo::Error::Failed(error.to_string()))?;
    Ok(Caller {
        uid,
        pid: credentials.process_id(),
        pidfd,
    })
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> system::Result<T> + Send + 'static,
) -> fdo::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| fdo::Error::Failed(error.to_string()))?
        .map_err(|failure| failed(&failure))
}

#[zbus::interface(name = "io.github.avbel.VaultkeeperBpf1")]
impl Service {
    /// Enrols the release build at `path` (it must carry a release signature, belong to the
    /// caller or root, and be writable by nobody else). Returns the digest. Asks for the
    /// administrator.
    async fn enroll(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        path: String,
    ) -> fdo::Result<String> {
        let _busy = self.busy();
        let sender = sender(&header)?;
        let who = caller(connection, sender).await?;
        authorize(connection, sender, templates::ACTION_ENROLL).await?;
        let entry =
            blocking(move || system::enroll(&PathBuf::from(path), false, Some(who.uid))).await?;
        Ok(hex(&entry.digest))
    }

    /// Protects the calling user's data and runtime directories. Only an enrolled build may
    /// call it; moving the protection to another data directory asks for the administrator.
    async fn register(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        data_dir: String,
        runtime_dir: String,
    ) -> fdo::Result<()> {
        let _busy = self.busy();
        let sender = sender(&header)?;
        let who = caller(connection, sender).await?;
        let pid = who.pid.ok_or_else(|| {
            fdo::Error::AccessDenied("the bus did not name the caller's process".to_owned())
        })?;
        let pidfd = who.pidfd;
        let uid = who.uid;
        let enrolled = blocking(move || system::caller_enrolled(pid, pidfd.as_ref())).await?;
        if !enrolled {
            return Err(fdo::Error::AccessDenied(
                "only an enrolled Vaultkeeper build may register its folders".to_owned(),
            ));
        }
        let user = blocking(move || {
            system::user_for(uid, &PathBuf::from(data_dir), &PathBuf::from(runtime_dir))
        })
        .await?;
        let moved = system::read_state()
            .map_err(|failure| failed(&failure))?
            .user(uid)
            .is_some_and(|old| old.data_path != user.data_path);
        let action = if moved {
            templates::ACTION_ENROLL
        } else {
            templates::ACTION_REGISTER
        };
        authorize(connection, sender, action).await?;
        blocking(move || system::store_user(user)).await?;
        Ok(())
    }

    /// The status file's text.
    fn status(&self) -> fdo::Result<String> {
        let _busy = self.busy();
        std::fs::read_to_string(vk_linux::bpf::STATUS_FILE)
            .map_err(|error| fdo::Error::Failed(error.to_string()))
    }
}

pub fn serve() -> system::Result<()> {
    system::require_root()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let activity = Arc::new(Activity {
            last: Mutex::new(Instant::now()),
            running: AtomicUsize::new(0),
        });
        let _connection = zbus::connection::Builder::system()
            .name(BUS_NAME)
            .serve_at(
                OBJECT_PATH,
                Service {
                    activity: Arc::clone(&activity),
                },
            )
            .build()
            .await
            .map_err(|error| system::Failure {
                code: system::exit::FAILED,
                message: format!("system bus: {error}"),
            })?;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if activity.idle_for().is_some_and(|idle| idle > IDLE) {
                return Ok(());
            }
        }
    })
}

//! The socket for the command line and the desktop app.
//!
//! The permissions of the socket let only root and the group `aegis` in. Each of them may
//! approve and block. What changes the behaviour for the future is for root alone.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

use aegis_common::protocol::{GROUP, MAX_REQUEST_BYTES, Request, Response};
use anyhow::Context;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Gid, Group, Uid, User};

use crate::guard::{Guard, Person};

/// For each account, so that nobody can keep the others out.
const MAX_CLIENTS: usize = 16;
/// How long a client may take to send its request, and to read the answer.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The clients of each account.
type Clients = Arc<Mutex<HashMap<u32, usize>>>;

/// One client. Dropping it makes room for the next one.
struct Place(Clients, u32);

impl Place {
    fn take(clients: &Clients, uid: u32) -> Option<Self> {
        let mut counts = clients.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(uid).or_default();
        if *count >= MAX_CLIENTS {
            return None;
        }
        *count += 1;
        Some(Place(Arc::clone(clients), uid))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.1);
            }
        }
    }
}

/// A connection that ends at a certain time, however slowly the client goes on.
struct Until<'a>(&'a UnixStream, Instant);

impl Until<'_> {
    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(Some(left)) }
    }
}

impl Read for Until<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(self.left()?)?;
        self.0.read(buffer)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(self.left()?)?;
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub fn listen(path: &Path) -> anyhow::Result<UnixListener> {
    let group = Group::from_name(GROUP)?.with_context(|| format!("there is no group {GROUP}"))?;
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    set_group(path, group.gid)?;
    Ok(listener)
}

fn set_group(path: &Path, group: Gid) -> io::Result<()> {
    chown(path, None, Some(group.as_raw()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
}

pub fn serve(listener: &UnixListener, guard: &Arc<Guard>) {
    let clients = Clients::default();
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::warn!("cannot accept a connection: {e}");
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let Ok(uid) = getsockopt(&stream, PeerCredentials).map(|peer| peer.uid()) else { continue };
        let Some(place) = Place::take(&clients, uid) else { continue };
        let guard = Arc::clone(guard);
        thread::spawn(move || {
            let _place = place;
            // A client that goes away in the middle is not worth a message.
            let _ = answer(&stream, &guard, uid);
        });
    }
}

fn answer(stream: &UnixStream, guard: &Arc<Guard>, uid: u32) -> io::Result<()> {
    let mut line = Vec::new();
    let input = Until(stream, Instant::now() + TIMEOUT);
    BufReader::new(input.take(MAX_REQUEST_BYTES)).read_until(b'\n', &mut line)?;
    let response = match serde_json::from_slice(&line) {
        Ok(request) => respond(guard, request, uid),
        Err(e) => Response::Error { message: format!("the request is not valid: {e}") },
    };
    Until(stream, Instant::now() + TIMEOUT)
        .write_all((serde_json::to_string(&response)? + "\n").as_bytes())
}

fn respond(guard: &Arc<Guard>, request: Request, uid: u32) -> Response {
    let name = User::from_uid(Uid::from_raw(uid)).ok().flatten().map(|user| user.name);
    let person = Person { uid, name: name.unwrap_or_else(|| "unknown".into()) };
    let result = match request {
        Request::Status => return Response::Status(guard.status()),
        Request::Devices => return Response::Devices { devices: guard.devices() },
        Request::Remembered => return Response::Remembered { devices: guard.remembered() },
        Request::AuditLog { limit } => {
            return Response::AuditLog { entries: guard.audit_log(limit) };
        }
        Request::Forget { key } => {
            return match guard.forget(&key, &person) {
                Ok(()) => Response::Done,
                Err(message) => Response::Error { message },
            };
        }
        Request::Approve { id, access, accept_risk, remember } => {
            guard.approve(&id, access, accept_risk, remember, &person)
        }
        Request::Block { id } => guard.block(&id, &person),
        Request::Eject { id } => guard.eject(&id, &person),
        Request::Rescan { id } => guard.rescan(&id, &person),
    };
    match result {
        Ok(device) => Response::Device { device },
        Err(message) => Response::Error { message },
    }
}

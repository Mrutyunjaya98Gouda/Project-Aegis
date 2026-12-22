//! The socket for the command line and the desktop app.
//!
//! The permissions of the socket let only root and the group `aegis` in. Each of them may
//! approve and block. What changes the behaviour for the future is for root alone.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use std::{fs, io, thread};

use aegis_common::protocol::{GROUP, MAX_REQUEST_BYTES, Request, Response};
use anyhow::Context;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Gid, Group, Uid, User};

use crate::guard::{Guard, Person};

const MAX_CLIENTS: usize = 32;
/// How long a client may take to send its request, or to read the answer.
const TIMEOUT: Duration = Duration::from_secs(5);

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
    let clients = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::warn!("cannot accept a connection: {e}");
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            clients.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (guard, clients) = (Arc::clone(guard), Arc::clone(&clients));
        thread::spawn(move || {
            // A client that goes away in the middle is not worth a message.
            let _ = answer(&stream, &guard);
            clients.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn answer(stream: &UnixStream, guard: &Arc<Guard>) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let uid = getsockopt(stream, PeerCredentials)?.uid();
    let mut line = Vec::new();
    BufReader::new(stream.take(MAX_REQUEST_BYTES)).read_until(b'\n', &mut line)?;
    let response = match serde_json::from_slice(&line) {
        Ok(request) => respond(guard, request, uid),
        Err(e) => Response::Error { message: format!("the request is not valid: {e}") },
    };
    let mut stream = stream;
    stream.write_all((serde_json::to_string(&response)? + "\n").as_bytes())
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

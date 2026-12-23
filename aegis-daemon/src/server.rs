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

#[cfg(test)]
mod tests {
    use aegis_common::config;
    use nix::unistd::getuid;

    use super::*;
    use crate::audit::Audit;
    use crate::linux::Linux;
    use crate::remembered::Store;

    /// These requests do not reach any device.
    fn guard(dir: &Path) -> Arc<Guard> {
        let system = Linux::new(config::Scan::default(), (Uid::from_raw(1), Gid::from_raw(1)));
        let audit = Audit::new(&dir.join("audit.jsonl"), dir, u64::MAX);
        let store = Store::load(&dir.join("remembered.json")).unwrap();
        Guard::new(Box::new(system), config::Policy::default(), 1, audit, store)
    }

    fn ask(guard: &Arc<Guard>, uid: u32, request: &str) -> String {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(request.as_bytes()).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        answer(&server, guard, uid).unwrap();
        drop(server);
        let mut answer = String::new();
        client.read_to_string(&mut answer).unwrap();
        answer
    }

    #[test]
    fn every_account_has_its_own_places() {
        let clients = Clients::default();
        let mut mine: Vec<_> =
            (0..MAX_CLIENTS).map(|_| Place::take(&clients, 1000).unwrap()).collect();
        assert!(Place::take(&clients, 1000).is_none());
        assert!(Place::take(&clients, 0).is_some());
        mine.pop();
        assert!(Place::take(&clients, 1000).is_some());
        drop(mine);
        assert!(clients.lock().unwrap().is_empty());
    }

    #[test]
    fn time_is_up_even_if_there_is_something_to_read() {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(b"x").unwrap();
        let mut late = Until(&server, Instant::now());
        assert_eq!(late.read(&mut [0]).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(late.write(b"x").unwrap_err().kind(), io::ErrorKind::TimedOut);
        let mut early = Until(&server, Instant::now() + TIMEOUT);
        assert_eq!(early.read(&mut [0]).unwrap(), 1);
        early.flush().unwrap();
    }

    #[test]
    fn every_request_gets_one_answer() {
        let dir = tempfile::tempdir().unwrap();
        let guard = guard(dir.path());
        for (request, expected) in [
            (Request::Status, "enforcing"),
            (Request::Devices, "devices"),
            (Request::Remembered, "devices"),
            (Request::AuditLog { limit: 5 }, "entries"),
            (Request::Block { id: "x".into() }, "there is no device x"),
            (Request::Eject { id: "x".into() }, "there is no device x"),
            (Request::Rescan { id: "x".into() }, "there is no device x"),
        ] {
            let answer = ask(&guard, getuid().as_raw(), &serde_json::to_string(&request).unwrap());
            assert!(answer.contains(expected) && answer.ends_with('\n'), "{request:?}: {answer}");
        }
        for request in ["", "\n", "{", "[]", "{\"no\":1}"] {
            assert!(ask(&guard, 0, request).contains("the request is not valid"), "{request}");
        }
        let endless = "x".repeat(MAX_REQUEST_BYTES as usize + 100);
        let (client, server) = UnixStream::pair().unwrap();
        let writer =
            thread::spawn(move || (&client).write_all(endless.as_bytes()).map(|()| client));
        answer(&server, &guard, 0).unwrap();
        drop(server);
        let _ = writer.join().unwrap();
    }

    #[test]
    fn forgetting_is_for_root_alone() {
        let dir = tempfile::tempdir().unwrap();
        let guard = guard(dir.path());
        let request = serde_json::to_string(&Request::Forget { key: "x".into() }).unwrap();
        assert!(ask(&guard, 4_000_000, &request).contains("only root"));
        assert!(ask(&guard, 0, &request).contains("no remembered device"));
    }
}

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};

pub const MAC_KEY_FILE: &str = "audit.key";
pub const SIGNING_KEY_FILE: &str = "audit-signing.pem";
pub const PUBLIC_KEY_FILE: &str = "audit-public.pem";

/// The secrets of a log. Whoever has them can write a different history.
pub struct Keys {
    pub mac: [u8; 32],
    pub signing: SigningKey,
}

/// Leaves the key itself out, so that it cannot reach a log through `{:?}`.
impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

fn invalid(path: &Path, what: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{}: {what}", path.display()))
}

/// Writes a file as a whole or not at all.
pub(crate) fn write_atomically(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    let temporary = Path::new(&name);
    match fs::remove_file(temporary) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(temporary)?;
    // Not at the creation, because the daemon's umask would take rights away.
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(temporary, path)?;
    File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

impl Keys {
    fn generate() -> io::Result<Self> {
        let (mut mac, mut seed) = ([0; 32], [0; 32]);
        getrandom::fill(&mut mac)?;
        getrandom::fill(&mut seed)?;
        Ok(Keys { mac, signing: SigningKey::from_bytes(&seed) })
    }

    /// Creates the keys that are missing in `dir`.
    pub fn load_or_create(dir: &Path) -> io::Result<Self> {
        let new = Self::generate()?;
        let mac_path = dir.join(MAC_KEY_FILE);
        if !mac_path.exists() {
            write_atomically(&mac_path, format!("{}\n", hex::encode(new.mac)).as_bytes(), 0o600)?;
        }
        let signing_path = dir.join(SIGNING_KEY_FILE);
        if !signing_path.exists() {
            let pem =
                new.signing.to_pkcs8_pem(LineEnding::LF).map_err(|e| invalid(&signing_path, e))?;
            write_atomically(&signing_path, pem.as_bytes(), 0o600)?;
        }
        let keys = Self::load(dir)?;
        let public_path = dir.join(PUBLIC_KEY_FILE);
        let pem = keys
            .signing
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| invalid(&public_path, e))?;
        if fs::read_to_string(&public_path).ok().as_deref() != Some(pem.as_str()) {
            write_atomically(&public_path, pem.as_bytes(), 0o644)?;
        }
        Ok(keys)
    }

    pub fn load(dir: &Path) -> io::Result<Self> {
        let mac_path = dir.join(MAC_KEY_FILE);
        let mac = hex::decode(fs::read_to_string(&mac_path)?.trim())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| invalid(&mac_path, "not 32 bytes in hexadecimal"))?;
        let signing_path = dir.join(SIGNING_KEY_FILE);
        let signing = SigningKey::from_pkcs8_pem(&fs::read_to_string(&signing_path)?)
            .map_err(|e| invalid(&signing_path, e))?;
        Ok(Keys { mac, signing })
    }
}

pub fn load_public_key(path: &Path) -> io::Result<VerifyingKey> {
    VerifyingKey::from_public_key_pem(&fs::read_to_string(path)?).map_err(|e| invalid(path, e))
}

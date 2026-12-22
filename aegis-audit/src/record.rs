//! The two kinds of records in a log, and how they are authenticated.
//!
//! This is the only place that knows the fields of format version 2. A change of the
//! format gets a new number there, and records with another number are refused here.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::json::{Json, parse};

pub const FORMAT_VERSION: u64 = 2;
pub const MAX_LINE_BYTES: usize = 1 << 20;

const ENTRY_CONTEXT: &[u8] = b"tamperlog-entry\0";
const HEAD_CONTEXT: &[u8] = b"tamperlog-head\0";
const GENESIS_CONTEXT: &[u8] = b"tamperlog-genesis\0";

pub type Hash = [u8; 32];

pub fn genesis_hash(log_id: &str) -> Hash {
    Sha256::new().chain_update(GENESIS_CONTEXT).chain_update(log_id).finalize().into()
}

fn mac(key: &[u8; 32], context: &[u8], content: &str) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(key)
        .expect("HMAC takes keys of any length")
        .chain_update(context)
        .chain_update(content)
}

/// One event. `prev_hash` ties it to everything before it.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub seq: u64,
    pub id: String,
    pub time_ns: u64,
    pub event_type: String,
    pub actor: String,
    pub description: String,
    pub metadata: Json,
    pub prev_hash: Hash,
    pub entry_hash: Hash,
    pub mac: Hash,
}

impl Entry {
    fn content(&self) -> BTreeMap<String, Json> {
        BTreeMap::from([
            ("v".into(), FORMAT_VERSION.into()),
            ("seq".into(), self.seq.into()),
            ("id".into(), self.id.as_str().into()),
            ("time_ns".into(), self.time_ns.into()),
            ("event_type".into(), self.event_type.as_str().into()),
            ("actor".into(), self.actor.as_str().into()),
            ("description".into(), self.description.as_str().into()),
            ("metadata".into(), self.metadata.clone()),
            ("prev_hash".into(), hex::encode(self.prev_hash).into()),
        ])
    }

    pub fn seal(&mut self, key: &[u8; 32]) {
        let content = Json::Object(self.content()).to_canonical();
        self.entry_hash = Sha256::digest(&content).into();
        self.mac = mac(key, ENTRY_CONTEXT, &content).finalize().into_bytes().into();
    }

    pub fn computed_hash(&self) -> Hash {
        Sha256::digest(Json::Object(self.content()).to_canonical()).into()
    }

    pub fn mac_is_valid(&self, key: &[u8; 32]) -> bool {
        let content = Json::Object(self.content()).to_canonical();
        mac(key, ENTRY_CONTEXT, &content).verify_slice(&self.mac).is_ok()
    }

    pub fn to_line(&self) -> String {
        let mut fields = self.content();
        fields.insert("entry_hash".into(), hex::encode(self.entry_hash).into());
        fields.insert("mac".into(), hex::encode(self.mac).into());
        Json::Object(fields).to_canonical() + "\n"
    }

    /// Reads a line, which must include its `\n`.
    pub fn from_line(line: &[u8]) -> Result<Self, String> {
        if line.len() > MAX_LINE_BYTES {
            return Err("it is too long".into());
        }
        let mut fields = Fields::parse(line)?;
        let entry = Entry {
            seq: fields.integer("seq")?,
            id: fields.text("id")?,
            time_ns: fields.integer("time_ns")?,
            event_type: fields.text("event_type")?,
            actor: fields.text("actor")?,
            description: fields.text("description")?,
            metadata: fields.take("metadata")?,
            prev_hash: fields.hash("prev_hash")?,
            entry_hash: fields.hash("entry_hash")?,
            mac: fields.hash("mac")?,
        };
        fields.finish()?;
        if !entry.metadata.is_valid_metadata() {
            return Err("metadata is not an object, or is nested too deeply".into());
        }
        Ok(entry)
    }
}

/// Commits to the number of entries and to all of them. Without it, the removal of the
/// newest entries would go unnoticed.
#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    pub log_id: String,
    pub size: u64,
    pub root: Hash,
    pub last_hash: Hash,
    pub time_ns: u64,
    pub mac: Hash,
    /// Empty if the log is not signed.
    pub signature: Vec<u8>,
}

impl Head {
    fn content(&self) -> BTreeMap<String, Json> {
        BTreeMap::from([
            ("v".into(), FORMAT_VERSION.into()),
            ("log_id".into(), self.log_id.as_str().into()),
            ("size".into(), self.size.into()),
            ("root".into(), hex::encode(self.root).into()),
            ("last_hash".into(), hex::encode(self.last_hash).into()),
            ("time_ns".into(), self.time_ns.into()),
        ])
    }

    fn signed_bytes(&self) -> Vec<u8> {
        [HEAD_CONTEXT, Json::Object(self.content()).to_canonical().as_bytes()].concat()
    }

    pub fn seal(&mut self, key: &[u8; 32], signing_key: &SigningKey) {
        let content = Json::Object(self.content()).to_canonical();
        self.mac = mac(key, HEAD_CONTEXT, &content).finalize().into_bytes().into();
        self.signature = signing_key.sign(&self.signed_bytes()).to_vec();
    }

    pub fn mac_is_valid(&self, key: &[u8; 32]) -> bool {
        let content = Json::Object(self.content()).to_canonical();
        mac(key, HEAD_CONTEXT, &content).verify_slice(&self.mac).is_ok()
    }

    pub fn signature_is_valid(&self, public_key: &VerifyingKey) -> bool {
        Signature::from_slice(&self.signature).is_ok_and(|signature| {
            public_key.verify_strict(&self.signed_bytes(), &signature).is_ok()
        })
    }

    pub fn to_line(&self) -> String {
        let mut fields = self.content();
        fields.insert("mac".into(), hex::encode(self.mac).into());
        fields.insert("signature".into(), hex::encode(&self.signature).into());
        Json::Object(fields).to_canonical() + "\n"
    }

    pub fn from_line(line: &[u8]) -> Result<Self, String> {
        let mut fields = Fields::parse(line)?;
        let head = Head {
            log_id: fields.text("log_id")?,
            size: fields.integer("size")?,
            root: fields.hash("root")?,
            last_hash: fields.hash("last_hash")?,
            time_ns: fields.integer("time_ns")?,
            mac: fields.hash("mac")?,
            signature: decode_hex(&fields.text("signature")?).ok_or("signature is not valid")?,
        };
        fields.finish()?;
        if decode_hex(&head.log_id).is_none_or(|id| id.len() != 16) {
            return Err("log_id is not valid".into());
        }
        if !matches!(head.signature.len(), 0 | 64) {
            return Err("signature has the wrong length".into());
        }
        Ok(head)
    }
}

/// The fields of a record, taken out one by one so that nothing is left over.
struct Fields(BTreeMap<String, Json>);

impl Fields {
    fn parse(line: &[u8]) -> Result<Self, String> {
        let text = line.strip_suffix(b"\n").ok_or("it does not end with a line break")?;
        let Json::Object(fields) = parse(text)? else {
            return Err("it is not an object".into());
        };
        let mut fields = Fields(fields);
        match fields.integer("v")? {
            FORMAT_VERSION => Ok(fields),
            other => Err(format!("format version {other} is not supported")),
        }
    }

    fn take(&mut self, name: &str) -> Result<Json, String> {
        self.0.remove(name).ok_or_else(|| format!("{name} is missing"))
    }

    fn integer(&mut self, name: &str) -> Result<u64, String> {
        match self.take(name)? {
            Json::Int(digits) => digits.parse().ok().filter(|n| *n <= i64::MAX as u64),
            _ => None,
        }
        .ok_or_else(|| format!("{name} is not a valid integer"))
    }

    fn text(&mut self, name: &str) -> Result<String, String> {
        match self.take(name)? {
            Json::Text(text) => Ok(text),
            _ => Err(format!("{name} is not text")),
        }
    }

    fn hash(&mut self, name: &str) -> Result<Hash, String> {
        decode_hex(&self.text(name)?)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!("{name} is not a hash"))
    }

    fn finish(self) -> Result<(), String> {
        match self.0.keys().next() {
            Some(name) => Err(format!("{name} is not a known field")),
            None => Ok(()),
        }
    }
}

/// Lower case only, so that every value has one spelling.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()
}

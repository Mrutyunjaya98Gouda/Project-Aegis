//! The root of the Merkle tree of RFC 9162, section 2.1.1, updated one leaf at a time.

use sha2::{Digest, Sha256};

use crate::record::Hash;

#[derive(Debug, Clone, Default)]
pub struct RootBuilder {
    size: u64,
    /// Roots of the complete subtrees, largest first. Their sizes are the set bits of `size`.
    subtrees: Vec<Hash>,
}

fn node(left: &Hash, right: &Hash) -> Hash {
    Sha256::new().chain_update([1]).chain_update(left).chain_update(right).finalize().into()
}

impl RootBuilder {
    pub fn add(&mut self, entry_hash: &Hash) {
        let mut subtree =
            Sha256::new().chain_update([0]).chain_update(entry_hash).finalize().into();
        for _ in 0..self.size.trailing_ones() {
            let left = self.subtrees.pop().expect("one subtree for each set bit");
            subtree = node(&left, &subtree);
        }
        self.subtrees.push(subtree);
        self.size += 1;
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn root(&self) -> Hash {
        self.subtrees
            .iter()
            .rev()
            .copied()
            .reduce(|right, left| node(&left, &right))
            .unwrap_or_else(|| Sha256::digest([]).into())
    }
}

//! Compact block filter matching for the BIP157 backend. Filters are matched against an index of
//! the wallet's scripts held apart from the wallet, so matching never waits on the wallet's lock.

pub mod node;

use super::wallet::{KeychainId, WalletIndexer};
use bdk_chain::{
    bitcoin::{Block, Transaction},
    spk_client::FullScanResponse,
    BlockId, ConfirmationBlockTime, Indexer, TxUpdate,
};
use std::{collections::HashSet, sync::Arc};

/// Scripts derived past each keychain's last revealed index for matching against filters. Kept well
/// below the wallet's lookahead, since every script matched is another chance of a false positive.
pub const MATCH_LOOKAHEAD: u32 = 50;

/// Bring `watch` up to date with the wallet's keychains, revealed scripts and coins. Revealing
/// never lowers an index, so a `wallet` that trails what `watch` has scanned narrows nothing. The
/// changesets are dropped: `watch` is never saved.
pub fn track_wallet(watch: &mut WalletIndexer, wallet: &WalletIndexer) {
    for (keychain, descriptor) in wallet.keychains() {
        watch
            .insert_descriptor(keychain, descriptor.clone())
            .expect("a keychain's descriptor never changes");
        if let Some(last_revealed) = wallet.last_revealed_index(keychain) {
            let _ = watch.reveal_to_target(keychain, last_revealed);
        }
    }
    for (_, outpoint, txout) in wallet.inner().txouts() {
        let _ = watch.index_txout(outpoint, txout);
    }
}

/// Our transactions in a fetched block; `chain_update` is left for the caller. The wallet indexes
/// them itself, so `last_active_indices` is left empty.
pub fn scan_block(
    watch: &mut WalletIndexer,
    block: &Block,
    height: u32,
) -> Option<FullScanResponse<KeychainId, ConfirmationBlockTime>> {
    let anchor = ConfirmationBlockTime {
        block_id: BlockId {
            height,
            hash: block.block_hash(),
        },
        confirmation_time: block.header.time.into(),
    };
    let mut tx_update = TxUpdate::<ConfirmationBlockTime>::default();
    let mut ours = HashSet::new();
    loop {
        let watched = watch.inner().all_spks().len();
        for tx in &block.txdata {
            let _ = watch.index_tx(tx);
            if !watch.is_tx_relevant(tx) {
                continue;
            }
            let txid = tx.compute_txid();
            if ours.insert(txid) {
                tx_update.txs.push(Arc::new(tx.clone()));
                tx_update.anchors.insert((anchor, txid));
            }
        }
        // A payment found in this pass may have moved the window onto scripts that a transaction
        // already passed over pays, so go again until it stops moving.
        if watch.inner().all_spks().len() == watched {
            break;
        }
    }
    if tx_update.txs.is_empty() {
        return None;
    }
    Some(FullScanResponse {
        tx_update,
        last_active_indices: Default::default(),
        chain_update: None,
    })
}

/// Our transaction from mempool gossip, recorded as seen at `seen_at` (unix seconds).
pub fn scan_unconfirmed(
    watch: &mut WalletIndexer,
    tx: &Transaction,
    seen_at: u64,
) -> Option<FullScanResponse<KeychainId, ConfirmationBlockTime>> {
    let _ = watch.index_tx(tx);
    if !watch.is_tx_relevant(tx) {
        return None;
    }
    let mut tx_update = TxUpdate::<ConfirmationBlockTime>::default();
    tx_update.txs.push(Arc::new(tx.clone()));
    tx_update.seen_ats.insert((tx.compute_txid(), seen_at));
    Some(FullScanResponse {
        tx_update,
        last_active_indices: Default::default(),
        chain_update: None,
    })
}

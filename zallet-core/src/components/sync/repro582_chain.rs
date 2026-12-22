//! A fake testnet chain for the #582 reproductions in `json_rpc::methods::repro582` and
//! `verify582`: test scaffolding for them, not part of the fix.
//!
//! Blocks above `BASE` are a coinbase plus whatever raw transactions a test supplies.
//! Each height's tree state carries the real Sapling note commitment frontier, so the
//! wallet's commitment tree, witnesses and anchors are consistent with the blocks.
//! Broadcast transactions are recorded, not sent anywhere.

use std::{
    collections::BTreeMap,
    ops::Range,
    sync::{Arc, Mutex},
};

use futures::{
    StreamExt as _,
    stream::{self, BoxStream},
};
use incrementalmerkletree::frontier::Frontier;
#[cfg(not(feature = "spend-index"))]
use transparent::address::TransparentAddress;
#[cfg(feature = "spend-index")]
use transparent::bundle::OutPoint;
use zcash_client_backend::data_api::{
    TransactionStatus,
    chain::{ChainState, CommitmentTreeRoot},
};
use zcash_primitives::{
    block::{Block, BlockHash, BlockHeader},
    transaction::Transaction,
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId},
};

use super::{WalletSync, batch_decryptor, initialize, status};
#[cfg(feature = "spend-index")]
use crate::components::chain::SpendStatus;
use crate::{
    components::{
        chain::{BlockLocator, Chain, ChainBlock, ChainError, ChainTx, ChainView, ReportedUpgrade},
        database::Database,
    },
    error::Error,
    network::Network,
};

/// A testnet height after NU5 activation (1,842,420) and before NU6 (2,976,000), so v5
/// transactions with the NU5 branch ID are current, and ZIP 212 is enforced. The
/// wallet birthday block of every test account.
pub(crate) const BASE: u32 = 2_000_000;

/// The value of each coinbase output, in zatoshis. Never spent.
const COINBASE_VALUE: u64 = 100_000;

fn compact_size(b: &mut Vec<u8>, n: usize) {
    assert!(n < 0xfd, "test counts are small");
    b.push(u8::try_from(n).expect("checked above"));
}

/// The serialised header of the block at `height`, and its hash.
fn header_bytes(prev: BlockHash, height: u32) -> (Vec<u8>, BlockHash) {
    let mut b = Vec::new();
    b.extend_from_slice(&4i32.to_le_bytes()); // version
    b.extend_from_slice(&prev.0);
    b.extend_from_slice(&[0; 32]); // merkle root
    b.extend_from_slice(&[0; 32]); // final Sapling root (not checked by the scanner)
    b.extend_from_slice(&height.to_le_bytes()); // time
    b.extend_from_slice(&0u32.to_le_bytes()); // bits
    let mut nonce = [0x58; 32];
    nonce[..4].copy_from_slice(&height.to_le_bytes());
    b.extend_from_slice(&nonce);
    compact_size(&mut b, 0); // empty solution
    let hash = BlockHeader::read(&b[..]).expect("valid header").hash();
    (b, hash)
}

/// A v5 (NU5) coinbase transaction with one P2PKH output to an all-zero key hash.
fn coinbase_tx(height: u32) -> Vec<u8> {
    let h = height.to_le_bytes();
    let script_sig = [0x03, h[0], h[1], h[2], 0x01, 0x58];
    let mut b = Vec::new();
    b.extend_from_slice(&(5u32 | (1 << 31)).to_le_bytes());
    b.extend_from_slice(&0x26A7_270Au32.to_le_bytes());
    b.extend_from_slice(&u32::from(BranchId::Nu5).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // lock time
    b.extend_from_slice(&height.to_le_bytes()); // expiry height
    compact_size(&mut b, 1);
    b.extend_from_slice(&[0; 32]);
    b.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    compact_size(&mut b, script_sig.len());
    b.extend_from_slice(&script_sig);
    b.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    compact_size(&mut b, 1);
    b.extend_from_slice(&COINBASE_VALUE.to_le_bytes());
    let script = [&[0x76, 0xa9, 0x14][..], &[0; 20][..], &[0x88, 0xac]].concat();
    compact_size(&mut b, script.len());
    b.extend_from_slice(&script);
    b.extend_from_slice(&[0, 0, 0]); // no Sapling spends, outputs, Orchard actions
    b
}

/// A block's hash, serialised header and serialised block.
type StoredBlock = (BlockHash, Vec<u8>, Vec<u8>);

/// The chain from `BASE` to `tip`.
#[derive(Clone)]
pub(crate) struct TestView {
    params: Network,
    /// Each block, by height.
    blocks: Arc<BTreeMap<u32, StoredBlock>>,
    /// The note commitment tree state as of the end of each block.
    states: Arc<BTreeMap<u32, ChainState>>,
    tip: u32,
}

impl TestView {
    /// Builds blocks `BASE..=tip`. `txs` maps a height above `BASE` to the raw
    /// transactions that follow its coinbase.
    pub(crate) fn new(params: Network, tip: u32, txs: &BTreeMap<u32, Vec<Vec<u8>>>) -> Self {
        let mut blocks = BTreeMap::new();
        let mut states = BTreeMap::new();
        let mut sapling: Frontier<sapling::Node, 32> = Frontier::empty();
        let mut prev = BlockHash([0; 32]);
        for height in BASE..=tip {
            let (header, hash) = header_bytes(prev, height);
            let mut raw_txs = vec![coinbase_tx(height)];
            if let Some(extra) = txs.get(&height) {
                raw_txs.extend(extra.iter().cloned());
            }
            let mut block = header.clone();
            compact_size(&mut block, raw_txs.len());
            for tx in &raw_txs {
                block.extend_from_slice(tx);
            }
            let parsed = Block::read(&block[..], &params).expect("a valid test block");
            for tx in parsed.vtx() {
                if let Some(bundle) = tx.sapling_bundle() {
                    for output in bundle.shielded_outputs() {
                        assert!(sapling.append(sapling::Node::from_cmu(output.cmu())));
                    }
                }
            }
            states.insert(
                height,
                ChainState::new(
                    BlockHeight::from_u32(height),
                    hash,
                    sapling.clone(),
                    Frontier::empty(),
                    Frontier::empty(),
                ),
            );
            blocks.insert(height, (hash, header, block));
            prev = hash;
        }
        Self {
            params,
            blocks: Arc::new(blocks),
            states: Arc::new(states),
            tip,
        }
    }

    fn hash(&self, height: u32) -> BlockHash {
        self.blocks[&height].0
    }

    fn block(&self, height: u32) -> Option<Block> {
        if height <= BASE || height > self.tip {
            return None;
        }
        let (_, _, block) = &self.blocks[&height];
        Some(Block::read(&block[..], &self.params).expect("a valid test block"))
    }

    fn block_stream(&self, heights: Range<u32>) -> BoxStream<'_, Result<Block, ChainError>> {
        let blocks: Vec<_> = heights.filter_map(|h| self.block(h)).map(Ok).collect();
        stream::iter(blocks).boxed()
    }
}

impl ChainView for TestView {
    async fn tip(&self) -> Result<ChainBlock, ChainError> {
        Ok(ChainBlock::new(
            BlockHeight::from_u32(self.tip),
            self.hash(self.tip),
        ))
    }

    async fn find_fork_point(
        &self,
        locator: &BlockLocator,
    ) -> Result<Option<ChainBlock>, ChainError> {
        Ok(locator.hashes().iter().find_map(|wanted| {
            self.blocks
                .iter()
                .find(|(_, (hash, _, _))| hash == wanted)
                .map(|(height, (hash, _, _))| {
                    ChainBlock::new(BlockHeight::from_u32(*height), *hash)
                })
        }))
    }

    async fn tree_state_as_of(
        &self,
        height: BlockHeight,
    ) -> Result<Option<ChainState>, ChainError> {
        Ok(self.states.get(&u32::from(height)).cloned())
    }

    async fn get_block_header(
        &self,
        height: BlockHeight,
    ) -> Result<Option<BlockHeader>, ChainError> {
        Ok(self
            .blocks
            .get(&u32::from(height))
            .map(|(_, header, _)| BlockHeader::read(&header[..]).expect("valid header")))
    }

    async fn get_block(&self, height: BlockHeight) -> Result<Option<Block>, ChainError> {
        Ok(self.block(u32::from(height)))
    }

    fn stream_blocks_to_tip(&self, start: BlockHeight) -> BoxStream<'_, Result<Block, ChainError>> {
        self.block_stream(u32::from(start)..self.tip + 1)
    }

    fn stream_blocks(
        &self,
        range: &Range<BlockHeight>,
    ) -> BoxStream<'_, Result<Block, ChainError>> {
        self.block_stream(u32::from(range.start)..u32::from(range.end))
    }

    async fn get_mempool_stream(
        &self,
    ) -> Result<Option<BoxStream<'_, Result<Transaction, ChainError>>>, ChainError> {
        Ok(None)
    }

    async fn get_transaction(&self, txid: TxId) -> Result<Option<ChainTx>, ChainError> {
        for height in BASE + 1..=self.tip {
            let block = self.block(height).expect("in range");
            if let Some(tx) = block.vtx().iter().find(|tx| tx.txid() == txid) {
                let mut raw = Vec::new();
                tx.write(&mut raw).expect("serialisable");
                return Ok(Some(ChainTx::new(
                    tx.clone(),
                    raw,
                    Some(self.hash(height)),
                    Some(BlockHeight::from_u32(height)),
                    Some(height),
                )));
            }
        }
        Ok(None)
    }

    async fn get_transaction_status(&self, _txid: TxId) -> Result<TransactionStatus, ChainError> {
        Ok(TransactionStatus::TxidNotRecognized)
    }

    #[cfg(feature = "spend-index")]
    async fn outpoint_spend_status(&self, _outpoint: &OutPoint) -> Result<SpendStatus, ChainError> {
        Ok(SpendStatus::Unspent)
    }

    #[cfg(not(feature = "spend-index"))]
    async fn get_address_unspent_outpoints(
        &self,
        _address: &TransparentAddress,
    ) -> Result<Vec<(TxId, u32)>, ChainError> {
        Ok(Vec::new())
    }

    #[cfg(not(feature = "spend-index"))]
    async fn get_address_tx_ids(
        &self,
        _address: &TransparentAddress,
        _range: Range<BlockHeight>,
    ) -> Result<Vec<TxId>, ChainError> {
        Ok(Vec::new())
    }

    #[cfg(all(zallet_build = "wallet", feature = "zcashd-import"))]
    async fn block_height(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, ChainError> {
        Ok(self
            .blocks
            .iter()
            .find(|(_, (h, _, _))| h == hash)
            .map(|(height, _)| BlockHeight::from_u32(*height)))
    }
}

/// A [`Chain`] over one [`TestView`] that records broadcast transactions.
#[derive(Clone)]
pub(crate) struct TestChain(pub(crate) TestView, pub(crate) Arc<Mutex<Vec<Transaction>>>);

impl TestChain {
    pub(crate) fn new(view: TestView) -> Self {
        Self(view, Arc::default())
    }

    /// The transactions broadcast so far.
    pub(crate) fn broadcast(&self) -> Vec<Transaction> {
        self.1.lock().expect("not poisoned").clone()
    }
}

impl Chain for TestChain {
    type View = TestView;

    fn params(&self) -> &Network {
        &self.0.params
    }

    async fn reported_upgrades(&self) -> Result<Vec<ReportedUpgrade>, Error> {
        Ok(Vec::new())
    }

    async fn broadcast_transaction(&self, tx: &Transaction) -> Result<(), ChainError> {
        self.1.lock().expect("not poisoned").push(tx.clone());
        Ok(())
    }

    async fn get_sapling_subtree_roots(
        &self,
    ) -> Result<Vec<CommitmentTreeRoot<sapling::Node>>, ChainError> {
        Ok(Vec::new())
    }

    async fn get_orchard_subtree_roots(
        &self,
    ) -> Result<Vec<CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>>, ChainError> {
        Ok(Vec::new())
    }

    async fn get_ironwood_subtree_roots(
        &self,
    ) -> Result<Vec<CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>>, ChainError> {
        Ok(Vec::new())
    }

    async fn snapshot(&self) -> Result<TestView, ChainError> {
        Ok(self.0.clone())
    }
}

/// Runs Zallet's start-up sync once against `chain`, as `zallet start` does, and
/// returns the height the wallet reports as fully scanned.
#[expect(
    clippy::await_holding_invalid_type,
    reason = "as in `WalletSync::spawn`, the batch decryptor and `initialize` each hold one \
              pooled connection for the whole sync; the test runs nothing else on the pool"
)]
pub(crate) async fn run_initialize(chain: &TestChain, db: &Database) -> Option<BlockHeight> {
    let params = *db.params();
    let (decryptor, engine) = WalletSync::build_decryptor();
    let engine_db = db.clone();
    let engine_task = tokio::spawn(async move {
        let mut conn = engine_db.handle().await.expect("a connection");
        let _ = batch_decryptor(params, conn.as_mut(), engine).await;
    });
    let (status, reader) = status::channel(100);
    let mut handle = db.handle().await.expect("a connection");
    initialize(chain, &params, handle.as_mut(), decryptor, None, &status)
        .await
        .expect("initial sync succeeds");
    engine_task.abort();
    drop(reader);
    use zcash_client_backend::data_api::WalletRead as _;
    handle
        .as_ref()
        .block_fully_scanned()
        .expect("readable")
        .map(|m| m.block_height())
}

//! More reproductions for #582, on the same fake chain as `repro582`, with the test IDs of
//! the #582 design tree's Appendix A. Every test prints `VERIFY582` lines.
//!
//! V-1, V-2 and W-1 import a spending key whose external viewing key is another account's
//! internal one (D8). Which account each wallet credits with the shared note varies between
//! wallets built the same way, so these tests assert what every wallet shows and print the
//! owners. V-3 and W-2 pay a TEX address (D11).

use std::{collections::BTreeMap, convert::Infallible};

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::{PaymentAddress, zip32::ExtendedSpendingKey};
use secrecy::{ExposeSecret as _, SecretVec};
use serde_json::{Value as JsonValue, json};
use transparent::{
    address::TransparentAddress,
    builder::{NoPqKeys, SpendInfo, TransparentInputInfo, TransparentSigningSet},
    bundle::{OutPoint, TxOut},
};
use zcash_client_backend::data_api::{
    AccountBirthday, AccountPurpose, WalletWrite, Zip32Derivation,
};
use zcash_keys::{
    address::Address,
    encoding::encode_extended_spending_key,
    keys::{UnifiedFullViewingKey, UnifiedSpendingKey},
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkConstants, Parameters as _},
    memo::MemoBytes,
    value::{COIN, Zatoshis},
};
use zip32::AccountId;

use super::{RpcImpl, RpcServer, WalletRpcImpl, WalletRpcServer};
use crate::{
    components::{
        database::Database,
        keystore::{
            BackupStatus, KeyStore,
            testing::{keystore_and_database_with_config, phrase},
        },
        sync::{
            WalletSync,
            repro582_chain::{BASE, TestChain, TestView, run_initialize},
            status,
        },
    },
    network::Network,
};

/// The block that carries the funding transaction.
const FUNDED_AT: u32 = BASE + 1;
/// The chain tip in every test.
const TIP: u32 = BASE + 20;
/// The amount each test tries to send, in ZEC.
const SEND_ZEC: f64 = 0.01;
/// Fresh wallets built by each attribution test (V-1, V-2).
const WALLETS: usize = 8;
/// Wallets W-1 builds, each with the same keys, chain and import order.
const W1_WALLETS: usize = 6;
/// Rescans W-1 causes in each wallet after the second import.
const W1_RESCANS: u8 = 2;
/// The pre-v4.7.0 account index used for the K4 account, as in R-14.
const K4_ACCOUNT_INDEX: u32 = 3;
/// What the send RPCs answer today when an account with no transparent key pays a TEX
/// address: the proposal has nowhere to put the ephemeral transparent output (D11).
const TEX_CHANGE_ERROR: &str = "Failed to propose transaction: Change output generation failed: The account cannot receive change in the Transparent pool.";

fn external_recipient(params: &Network) -> String {
    let key =
        zcash_keys::keys::sapling::spending_key(&[0x77; 32], params.coin_type(), AccountId::ZERO)
            .expect("valid key");
    Address::Sapling(Box::new(key.default_address().1)).encode(params)
}

/// A v5 transaction paying one Sapling note of `COIN` minus the ZIP 317 fee to `to`.
fn funding_tx(params: &Network, to: &PaymentAddress, tag: u8) -> Vec<u8> {
    let input_value = Zatoshis::const_from_u64(COIN);
    let mut signing = TransparentSigningSet::new();
    let pubkey =
        signing.add_key(secp256k1::SecretKey::from_secret_bytes([tag; 32]).expect("valid key"));
    let funder = TransparentAddress::from_pubkey(&pubkey);
    let builder_paying = |value: Zatoshis| {
        let mut builder = Builder::new(
            *params,
            BlockHeight::from_u32(FUNDED_AT),
            BuildConfig::Standard {
                sapling_anchor: Some(sapling::Anchor::empty_tree()),
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder.add_transparent_input(
            TransparentInputInfo::from_parts(
                OutPoint::new([tag; 32], 0),
                TxOut::new(input_value, funder.script().into()),
                SpendInfo::P2pkh { pubkey },
            )
            .expect("matching key"),
        );
        builder
            .add_sapling_output::<Infallible>(None, *to, value, MemoBytes::empty())
            .expect("valid output");
        builder
    };
    let fee = builder_paying(Zatoshis::ZERO)
        .get_fee(&FeeRule::standard())
        .expect("fee computable");
    let prover = LocalTxProver::bundled();
    let built = builder_paying((input_value - fee).expect("fee below one coin"))
        .build(
            &signing,
            &NoPqKeys,
            &[],
            &[],
            UnwrapErr(SysRng),
            &prover,
            &prover,
            &FeeRule::standard(),
        )
        .expect("the funding transaction builds");
    let mut raw = Vec::new();
    built.transaction().write(&mut raw).expect("serialisable");
    raw
}

fn funded_chain(params: &Network, payees: &[&PaymentAddress]) -> TestChain {
    let txs = payees
        .iter()
        .enumerate()
        .map(|(i, to)| funding_tx(params, to, 0x61 + u8::try_from(i).expect("few payees")))
        .collect();
    TestChain::new(TestView::new(
        *params,
        TIP,
        &BTreeMap::from([(FUNDED_AT, txs)]),
    ))
}

async fn birthday(chain: &TestChain) -> AccountBirthday {
    use crate::components::chain::{Chain, ChainView};
    let view = chain.snapshot().await.expect("snapshot");
    AccountBirthday::from_parts(
        view.tree_state_as_of(BlockHeight::from_u32(BASE))
            .await
            .expect("state")
            .expect("present"),
        None,
    )
}

fn rpc_module(
    db: &Database,
    keystore: &KeyStore,
    chain: &TestChain,
) -> (
    jsonrpsee::RpcModule<RpcImpl<TestChain>>,
    status::SyncStatusWriter,
) {
    let (writer, reader) = status::channel(100);
    writer.set_tip(BlockHeight::from_u32(TIP));
    writer.set_fully_synced(Some(BlockHeight::from_u32(TIP)));
    writer.mark_tip_reached();
    let mut module =
        RpcImpl::new(db.clone(), keystore.clone(), chain.clone(), reader.clone()).into_rpc();
    module
        .merge(
            WalletRpcImpl::new(
                db.clone(),
                keystore.clone(),
                chain.clone(),
                WalletSync::build_decryptor().0,
                reader,
                10,
            )
            .into_rpc(),
        )
        .expect("no method name clashes");
    (module, writer)
}

async fn call<T: Send + Sync + 'static>(
    rpc: &jsonrpsee::RpcModule<T>,
    method: &str,
    params: JsonValue,
) -> JsonValue {
    let request =
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let (response, _rx) = rpc
        .raw_json_request(&request, 1)
        .await
        .expect("a JSON-RPC response");
    let response: JsonValue = serde_json::from_str(&response).expect("JSON");
    println!("VERIFY582 {method} -> {response}");
    response
}

async fn unspent<T: Send + Sync + 'static>(rpc: &jsonrpsee::RpcModule<T>) -> Vec<JsonValue> {
    call(rpc, "z_listunspent", json!([])).await["result"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn encode_key(params: &Network, key: &ExtendedSpendingKey) -> String {
    encode_extended_spending_key(
        zcash_keys::constants::hrp_sapling_extended_spending_key(params.network_type()),
        key,
    )
}

fn encode_viewing_key(params: &Network, key: &ExtendedSpendingKey) -> String {
    #[allow(deprecated)]
    let extfvk = key.to_extended_full_viewing_key();
    zcash_keys::encoding::encode_extended_full_viewing_key(
        zcash_keys::constants::hrp_sapling_extended_full_viewing_key(params.network_type()),
        &extfvk,
    )
}

fn sapling(params: &Network, address: &PaymentAddress) -> String {
    Address::Sapling(Box::new(*address)).encode(params)
}

/// Labels every account `z_listaccounts` reports that `labels` does not yet know as `label`.
async fn label_new_accounts<T: Send + Sync + 'static>(
    rpc: &jsonrpsee::RpcModule<T>,
    labels: &mut BTreeMap<String, &'static str>,
    label: &'static str,
) {
    let accounts = call(rpc, "z_listaccounts", json!([])).await;
    for account in accounts["result"].as_array().expect("accounts") {
        let uuid = account["account_uuid"].as_str().expect("uuid").to_string();
        labels.entry(uuid).or_insert(label);
    }
}

/// V-1 (D8, S-view): a view-only account for key A and a spending account for
/// B = A.derive_internal(), imported in either order. B's default address is A's change
/// address, so a note paid to B's own address is visible to both accounts. Records, per
/// wallet, which account holds the note and what `z_sendmany` from B's address answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_view_only_key_and_its_spending_change_key() {
    let mut tally = BTreeMap::<String, usize>::new();
    for run in 0..WALLETS {
        let datadir = tempfile::tempdir().unwrap();
        let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
        let params = *db.params();
        let a = zcash_keys::keys::sapling::spending_key(
            &[0x66; 32],
            params.coin_type(),
            AccountId::ZERO,
        )
        .expect("valid key");
        let b = a.derive_internal().expect("a valid internal key");
        let b_address = b.default_address().1;
        assert_eq!(
            b_address,
            a.to_diversifiable_full_viewing_key().change_address().1
        );
        let chain = funded_chain(&params, &[&b_address]);
        let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
        let mut labels = BTreeMap::new();
        let view_first = run % 2 == 0;
        for step in 0..2 {
            if (step == 0) == view_first {
                let r = call(
                    &rpc,
                    "z_importviewingkey",
                    json!([encode_viewing_key(&params, &a), "yes", FUNDED_AT]),
                )
                .await;
                assert_eq!(r["error"], JsonValue::Null, "z_importviewingkey succeeds");
                label_new_accounts(&rpc, &mut labels, "view-only A").await;
            } else {
                let r = call(
                    &rpc,
                    "z_importkey",
                    json!([encode_key(&params, &b), "yes", FUNDED_AT]),
                )
                .await;
                assert_eq!(r["error"], JsonValue::Null, "z_importkey succeeds");
                label_new_accounts(&rpc, &mut labels, "spending B").await;
            }
            // As in R-8: sync after each import, so the next start height is below the tip.
            run_initialize(&chain, &db).await;
        }
        assert_eq!(labels.len(), 2, "two accounts");
        let notes = unspent(&rpc).await;
        assert_eq!(notes.len(), 1, "the note is listed once");
        let owner = labels[notes[0]["account_uuid"].as_str().expect("uuid")];
        let send = call(
            &rpc,
            "z_sendmany",
            json!([sapling(&params, &b_address), [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, null, "FullPrivacy"]),
        )
        .await;
        let order = if view_first {
            "view-only A first"
        } else {
            "spending B first"
        };
        let outcome = format!(
            "{order}: owner {owner}, is_watch_only {}, z_sendmany from B's address -> {}",
            notes[0]["is_watch_only"], send["error"]
        );
        println!("VERIFY582 V-1 run {run}: {outcome}");
        // B cannot spend the note today, whichever account holds it.
        let (watch_only, refusal) = if owner == "view-only A" {
            (
                true,
                json!({"code": -4, "message": "Failed to propose transaction: Insufficient balance (have 0, need 1010000 including fee)"}),
            )
        } else {
            (
                false,
                json!({"code": -5, "message": "Invalid from address, no payment source found for address."}),
            )
        };
        assert_eq!(notes[0]["is_watch_only"], watch_only);
        assert_eq!(send["error"], refusal);
        *tally.entry(outcome).or_default() += 1;
        assert!(chain.broadcast().is_empty());
    }
    println!("VERIFY582 V-1 tally: {tally:#?}");
}

/// V-2 (D8): a seed account holds a note at its own Sapling change address; then the
/// account's Sapling change key B0 = A0.derive_internal() is imported with `z_importkey`
/// and a rescan. Records which account holds the note after the rescan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_seed_accounts_change_key_imported() {
    let mut tally = BTreeMap::<String, usize>::new();
    for run in 0..WALLETS {
        let datadir = tempfile::tempdir().unwrap();
        let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
        let params = *db.params();
        let seed_fp = keystore
            .encrypt_and_store_mnemonic(phrase([7; 32]), BackupStatus::Confirmed)
            .await
            .unwrap();
        let seed = keystore.decrypt_seed(&seed_fp).await.unwrap();
        let usk =
            UnifiedSpendingKey::from_seed(&params, seed.expose_secret(), AccountId::ZERO).unwrap();
        let a0 = usk.sapling().expect("a Sapling key").clone();
        let b0 = a0.derive_internal().expect("a valid internal key");
        let change_address = a0.to_diversifiable_full_viewing_key().change_address().1;
        assert_eq!(b0.default_address().1, change_address);
        let chain = funded_chain(&params, &[&change_address]);
        let bd = birthday(&chain).await;
        db.handle()
            .await
            .unwrap()
            .as_mut()
            .create_account("seed", &seed, &bd, None)
            .unwrap();
        run_initialize(&chain, &db).await;
        let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
        let mut labels = BTreeMap::new();
        label_new_accounts(&rpc, &mut labels, "seed account").await;
        let before = unspent(&rpc).await;
        assert_eq!(before.len(), 1, "the seed account sees the note");
        let owner_before = labels[before[0]["account_uuid"].as_str().expect("uuid")];
        assert_eq!(owner_before, "seed account");

        let r = call(
            &rpc,
            "z_importkey",
            json!([encode_key(&params, &b0), "yes", FUNDED_AT]),
        )
        .await;
        assert_eq!(r["error"], JsonValue::Null, "z_importkey succeeds");
        label_new_accounts(&rpc, &mut labels, "imported B0").await;
        run_initialize(&chain, &db).await;
        let after = unspent(&rpc).await;
        assert_eq!(after.len(), 1, "the note is listed once");
        let owner_after = labels[after[0]["account_uuid"].as_str().expect("uuid")];
        let outcome = format!(
            "accounts {}, owner before import {owner_before}, after {owner_after}, walletInternal {}",
            labels.len(),
            after[0]["walletInternal"]
        );
        println!("VERIFY582 V-2 run {run}: {outcome}");
        assert_eq!(labels.len(), 2, "the import creates a second account");
        // The seed account holds the note at its internal address; B0 at its external one.
        assert_eq!(after[0]["walletInternal"], owner_after == "seed account");
        *tally.entry(outcome).or_default() += 1;
    }
    println!("VERIFY582 V-2 tally: {tally:#?}");
}

/// A wallet whose only account is a key imported with `z_importkey`, funded and synced.
async fn imported_key_wallet(
    datadir: &tempfile::TempDir,
) -> (KeyStore, Database, TestChain, String) {
    let (keystore, db) = keystore_and_database_with_config(datadir, None, |_| {}).await;
    let params = *db.params();
    let key =
        zcash_keys::keys::sapling::spending_key(&[0x12; 32], params.coin_type(), AccountId::ZERO)
            .expect("valid key");
    let address = key.default_address().1;
    let chain = funded_chain(&params, &[&address]);
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let imported = call(
        &rpc,
        "z_importkey",
        json!([encode_key(&params, &key), "yes", FUNDED_AT]),
    )
    .await;
    assert_eq!(imported["error"], JsonValue::Null, "z_importkey succeeds");
    run_initialize(&chain, &db).await;
    (keystore, db, chain, sapling(&params, &address))
}

/// V-3 (D11): `z_sendmany` from a key imported with `z_importkey` to a TEX address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v3_tex_recipient_from_imported_key() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db, chain, from) = imported_key_wallet(&datadir).await;
    let params = *db.params();
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let tex = Address::Tex([0x42; 20]).encode(&params);
    let r = call(
        &rpc,
        "z_sendmany",
        json!([from, [{"address": tex, "amount": SEND_ZEC}], 1, null, "NoPrivacy"]),
    )
    .await;
    println!(
        "VERIFY582 V-3 z_sendmany to a TEX address from K1: {}",
        r["error"]
    );
    assert_eq!(r["error"], json!({"code": -4, "message": TEX_CHANGE_ERROR}));
    assert!(chain.broadcast().is_empty());
}

/// Which labelled account `z_listunspent` lists the wallet's single note under.
async fn owner<T: Send + Sync + 'static>(
    rpc: &jsonrpsee::RpcModule<T>,
    labels: &BTreeMap<String, &'static str>,
) -> &'static str {
    let notes = unspent(rpc).await;
    assert_eq!(notes.len(), 1, "the note is listed once");
    labels[notes[0]["account_uuid"].as_str().expect("uuid")]
}

/// W-1 (D8): a key A and its internal key B = A.derive_internal() are imported with
/// `z_importkey`, always A first, with a sync after each import, in identically built
/// wallets. Each wallet is then rescanned `W1_RESCANS` times by importing an unrelated key
/// from the funding height. Records which account holds the note after each step. Keys,
/// chain and order are the same in every wallet, so a different owner between wallets, or
/// a move on a rescan, comes from the scanner's key order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w1_key_then_its_change_key_owner_by_wallet_and_rescan() {
    let mut sequences = Vec::new();
    for run in 0..W1_WALLETS {
        let datadir = tempfile::tempdir().unwrap();
        let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
        let params = *db.params();
        let a = zcash_keys::keys::sapling::spending_key(
            &[0x5a; 32],
            params.coin_type(),
            AccountId::ZERO,
        )
        .expect("valid key");
        let b = a.derive_internal().expect("a valid internal key");
        let b_address = b.default_address().1;
        assert_eq!(
            b_address,
            a.to_diversifiable_full_viewing_key().change_address().1
        );
        let chain = funded_chain(&params, &[&b_address]);
        let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
        let mut labels = BTreeMap::new();
        let mut owners = Vec::new();
        for (label, key) in [("A", &a), ("B", &b)] {
            let r = call(
                &rpc,
                "z_importkey",
                json!([encode_key(&params, key), "yes", FUNDED_AT]),
            )
            .await;
            assert_eq!(r["error"], JsonValue::Null, "z_importkey succeeds");
            label_new_accounts(&rpc, &mut labels, label).await;
            run_initialize(&chain, &db).await;
            owners.push(owner(&rpc, &labels).await);
        }
        for rescan in 0..W1_RESCANS {
            let unrelated = zcash_keys::keys::sapling::spending_key(
                &[0xa0 + rescan; 32],
                params.coin_type(),
                AccountId::ZERO,
            )
            .expect("valid key");
            let r = call(
                &rpc,
                "z_importkey",
                json!([encode_key(&params, &unrelated), "yes", FUNDED_AT]),
            )
            .await;
            assert_eq!(r["error"], JsonValue::Null, "z_importkey succeeds");
            label_new_accounts(&rpc, &mut labels, "unrelated").await;
            run_initialize(&chain, &db).await;
            owners.push(owner(&rpc, &labels).await);
        }
        assert_eq!(
            labels.values().filter(|l| **l != "unrelated").count(),
            2,
            "accounts A and B"
        );
        println!("VERIFY582 W-1 run {run}: owner after A, after B, after each rescan: {owners:?}");
        assert!(chain.broadcast().is_empty());
        sequences.push(owners);
    }
    let after_b: Vec<&str> = sequences.iter().map(|s| s[1]).collect();
    let moved_on_a_rescan = sequences
        .iter()
        .filter(|s| s[1..].windows(2).any(|w| w[0] != w[1]))
        .count();
    println!(
        "VERIFY582 W-1 summary: owner after B per wallet {after_b:?}; wallets whose note moved on an unrelated rescan: {moved_on_a_rescan} of {W1_WALLETS}"
    );
}

/// The kinds W-2 builds, with the RPC each pays the TEX address through.
#[derive(Clone, Copy, Debug)]
enum TexCase {
    /// A seed account, `z_sendfromaccount`.
    K0FromAccount,
    /// A key imported with `z_importkey`, `z_sendfromaccount`.
    K1FromAccount,
    /// A migrated standalone key with no derivation (as R-12), `z_sendmany`.
    K2SendMany,
    /// A migrated legacy child (as R-13), `z_sendmany`.
    K3SendMany,
    /// A pre-v4.7.0 key with a legacy-seed derivation (as R-14), `z_sendmany`.
    K4SendMany,
}

/// Builds the case's wallet, funds its Sapling address, and pays a TEX address from it.
/// Returns the RPC's error.
async fn tex_case(case: TexCase) -> JsonValue {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    let tex = Address::Tex([0x42; 20]).encode(&params);
    let payment = json!([{"address": tex, "amount": SEND_ZEC}]);
    let (address, chain) = match case {
        TexCase::K0FromAccount => {
            let seed_fp = keystore
                .encrypt_and_store_mnemonic(phrase([7; 32]), BackupStatus::Confirmed)
                .await
                .unwrap();
            let seed = keystore.decrypt_seed(&seed_fp).await.unwrap();
            let usk = UnifiedSpendingKey::from_seed(&params, seed.expose_secret(), AccountId::ZERO)
                .unwrap();
            let address = usk.sapling().expect("a Sapling key").default_address().1;
            let chain = funded_chain(&params, &[&address]);
            let bd = birthday(&chain).await;
            db.handle()
                .await
                .unwrap()
                .as_mut()
                .create_account("seed", &seed, &bd, None)
                .unwrap();
            run_initialize(&chain, &db).await;
            (address, chain)
        }
        TexCase::K1FromAccount => {
            let key = zcash_keys::keys::sapling::spending_key(
                &[0x12; 32],
                params.coin_type(),
                AccountId::ZERO,
            )
            .expect("valid key");
            let address = key.default_address().1;
            let chain = funded_chain(&params, &[&address]);
            let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
            let r = call(
                &rpc,
                "z_importkey",
                json!([encode_key(&params, &key), "yes", FUNDED_AT]),
            )
            .await;
            assert_eq!(r["error"], JsonValue::Null, "z_importkey succeeds");
            run_initialize(&chain, &db).await;
            (address, chain)
        }
        TexCase::K2SendMany => {
            let key = zcash_keys::keys::sapling::spending_key(
                &[0x13; 32],
                params.coin_type(),
                AccountId::ZERO,
            )
            .expect("valid key");
            keystore
                .encrypt_and_store_standalone_sapling_key(&key)
                .await
                .unwrap();
            let address = key.default_address().1;
            let chain = funded_chain(&params, &[&address]);
            let bd = birthday(&chain).await;
            #[allow(deprecated)]
            let efvk = key.to_extended_full_viewing_key();
            let ufvk = UnifiedFullViewingKey::from_sapling_extended_full_viewing_key(efvk)
                .expect("a Sapling-only UFVK");
            db.handle()
                .await
                .unwrap()
                .as_mut()
                .import_account_ufvk(
                    "zcashd legacy sapling 0",
                    &ufvk,
                    &bd,
                    AccountPurpose::Spending { derivation: None },
                    Some("zcashd_sapling_key"),
                )
                .unwrap();
            run_initialize(&chain, &db).await;
            (address, chain)
        }
        TexCase::K3SendMany => {
            let mnemonic_fp = keystore
                .encrypt_and_store_mnemonic(phrase([9; 32]), BackupStatus::Confirmed)
                .await
                .unwrap();
            let seed = keystore.decrypt_seed(&mnemonic_fp).await.unwrap();
            let parent = zcash_keys::keys::sapling::spending_key(
                seed.expose_secret(),
                params.coin_type(),
                AccountId::try_from(super::super::utils::ZCASH_LEGACY_ACCOUNT).unwrap(),
            )
            .unwrap();
            let child =
                ExtendedSpendingKey::from_path(&parent, &[zip32::ChildIndex::hardened(0)]).unwrap();
            let chain = funded_chain(&params, &[&child.default_address().1]);
            let bd = birthday(&chain).await;
            let (_, address) = super::super::testing::import_legacy_sapling_child(
                db.handle().await.unwrap().as_mut(),
                "zcashd legacy sapling 0",
                seed.expose_secret(),
                0,
                &bd,
            );
            assert_eq!(address, child.default_address().1);
            run_initialize(&chain, &db).await;
            (address, chain)
        }
        TexCase::K4SendMany => {
            let legacy_seed = [0x22u8; 32];
            let legacy_fp = keystore
                .encrypt_and_store_legacy_seed(&SecretVec::new(legacy_seed.to_vec()))
                .await
                .unwrap();
            let account_index = AccountId::try_from(K4_ACCOUNT_INDEX).unwrap();
            let key: ExtendedSpendingKey = zcash_keys::keys::sapling::spending_key(
                &legacy_seed,
                params.coin_type(),
                account_index,
            )
            .expect("valid key");
            keystore
                .encrypt_and_store_standalone_sapling_key(&key)
                .await
                .unwrap();
            let address = key.default_address().1;
            let chain = funded_chain(&params, &[&address]);
            let bd = birthday(&chain).await;
            let ufvk = UnifiedSpendingKey::from_parts(None, Some(key), None)
                .unwrap()
                .to_unified_full_viewing_key();
            db.handle()
                .await
                .unwrap()
                .as_mut()
                .import_account_ufvk(
                    "zcashd legacy sapling 0",
                    &ufvk,
                    &bd,
                    AccountPurpose::Spending {
                        derivation: Some(Zip32Derivation::new(legacy_fp, account_index, None)),
                    },
                    Some("zcashd_sapling_key"),
                )
                .unwrap();
            run_initialize(&chain, &db).await;
            (address, chain)
        }
    };
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    assert_eq!(unspent(&rpc).await.len(), 1, "the funding note is visible");
    let response = match case {
        TexCase::K0FromAccount | TexCase::K1FromAccount => {
            let accounts = call(&rpc, "z_listaccounts", json!([])).await;
            let uuid = accounts["result"][0]["account_uuid"]
                .as_str()
                .expect("one account")
                .to_string();
            call(
                &rpc,
                "z_sendfromaccount",
                json!([uuid, "sapling", payment, 1, "NoPrivacy"]),
            )
            .await
        }
        TexCase::K2SendMany | TexCase::K3SendMany | TexCase::K4SendMany => {
            call(
                &rpc,
                "z_sendmany",
                json!([sapling(&params, &address), payment, 1, null, "NoPrivacy"]),
            )
            .await
        }
    };
    assert!(chain.broadcast().is_empty(), "nothing broadcast");
    response["error"].clone()
}

/// W-2 (D11): a TEX payment from each kind of account, K0 and K1 through
/// `z_sendfromaccount`, K2, K3 and K4 through `z_sendmany`. Every answer is printed before
/// the assertions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w2_tex_recipient_today_by_kind_and_rpc() {
    let mut outcomes = Vec::new();
    for case in [
        TexCase::K0FromAccount,
        TexCase::K1FromAccount,
        TexCase::K2SendMany,
        TexCase::K3SendMany,
        TexCase::K4SendMany,
    ] {
        let error = tex_case(case).await;
        println!("VERIFY582 W-2 {case:?}: {error}");
        outcomes.push((case, error));
    }
    println!("VERIFY582 W-2 summary: {outcomes:#?}");
    for (case, error) in outcomes {
        let expected = match case {
            TexCase::K0FromAccount => {
                json!({"code": -8, "message": "This payment requires more than one transaction, which a PCZT cannot\nrepresent. Use z_sendmany instead."})
            }
            TexCase::K1FromAccount | TexCase::K2SendMany | TexCase::K4SendMany => {
                json!({"code": -4, "message": TEX_CHANGE_ERROR})
            }
            TexCase::K3SendMany => {
                json!({"code": -4, "message": "Account-level key derivation is not supported for legacy Sapling child accounts."})
            }
        };
        assert_eq!(error, expected, "{case:?}");
    }
}

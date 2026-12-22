//! Reproductions of #582 and #964: funds at a standalone Sapling key are listed but cannot
//! be spent on any send path, and the PCZT path cannot prove a Sapling spend.
//!
//! Each test funds an address with a real v5 transaction carrying a Sapling output, mines
//! it into a fake testnet block, syncs the wallet through Zallet's start-up sync, and then
//! drives the RPCs. Every test asserts what Zallet does today and prints `REPRO582` lines.
//! R-0 is the control: the same funding, spent from a seed account, reaches broadcast.
//! The test IDs are those of the #582 design tree's Appendix A; `verify582` has the rest.
//!
//! These modules, the fake chain in `sync::repro582_chain`, and `application::app_config`
//! (which the send paths read their configuration through) are test scaffolding for these
//! reproductions, not part of the fix.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    time::{Duration, Instant},
};

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::{PaymentAddress, zip32::ExtendedSpendingKey};
use secrecy::{ExposeSecret as _, SecretVec};
use serde_json::{Value as JsonValue, json};
use transparent::{
    address::TransparentAddress,
    builder::{NoPqKeys, SpendInfo, TransparentInputInfo, TransparentSigningSet},
    bundle::{OutPoint, TxOut},
};
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, AccountPurpose, WalletRead, WalletWrite, Zip32Derivation,
        wallet::create_pczt_from_proposal,
    },
    wallet::OvkPolicy,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::{
    address::Address,
    encoding::encode_extended_spending_key,
    keys::{UnifiedFullViewingKey, UnifiedSpendingKey},
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::{self, FeeRule},
};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkConstants, Parameters as _},
    memo::MemoBytes,
    value::{COIN, Zatoshis},
};
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::{RpcImpl, RpcServer, WalletRpcImpl, WalletRpcServer, pczt_prove, pczt_sign};
use crate::{
    components::{
        database::Database,
        json_rpc::payments::{
            AmountParameter, build_request, confirmations_policy_for_minconf, parse_privacy_policy,
            propose_and_check, spend_policy_for,
        },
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
/// The chain tip in every test: well past the funding block, so the note has enough
/// confirmations under any policy the send RPCs apply.
const TIP: u32 = BASE + 20;
/// The amount each test tries to send, in ZEC.
const SEND_ZEC: f64 = 0.01;
/// How long to wait for an asynchronous send operation to finish.
const OPERATION_DEADLINE: Duration = Duration::from_secs(600);

/// A Sapling key no wallet here holds: the recipient of every test payment.
fn external_recipient(params: &Network) -> String {
    let key =
        zcash_keys::keys::sapling::spending_key(&[0x77; 32], params.coin_type(), AccountId::ZERO)
            .expect("valid key");
    Address::Sapling(Box::new(key.default_address().1)).encode(params)
}

/// A v5 transaction that pays one Sapling note of `COIN` minus the ZIP 317 fee to `to`,
/// funded by a transparent coin no wallet here owns. `tag` makes its input distinct.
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

/// The chain with `payees` each paid one note in block `FUNDED_AT`.
fn funded_chain(params: &Network, payees: &[&PaymentAddress]) -> TestChain {
    let txs = payees
        .iter()
        .enumerate()
        .map(|(i, to)| funding_tx(params, to, 0x41 + u8::try_from(i).expect("few payees")))
        .collect();
    TestChain::new(TestView::new(
        *params,
        TIP,
        &BTreeMap::from([(FUNDED_AT, txs)]),
    ))
}

/// The account birthday every test account uses: the empty chain state at `BASE`.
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

/// The general and wallet RPC methods over `db` and `keystore`, reporting the wallet
/// synced at `TIP`.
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
    println!("REPRO582 {method} -> {response}");
    response
}

/// Polls until the operation `opid` finishes, and returns its status entry.
async fn wait_for<T: Send + Sync + 'static>(
    rpc: &jsonrpsee::RpcModule<T>,
    opid: &str,
) -> JsonValue {
    let started = Instant::now();
    loop {
        let r = call(rpc, "z_getoperationstatus", json!([[opid]])).await;
        let op = r["result"][0].clone();
        if (op["status"] != "queued" && op["status"] != "executing")
            || started.elapsed() > OPERATION_DEADLINE
        {
            return op;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The unspent notes `z_listunspent` reports, as (address, value in zatoshis, spendable).
async fn unspent<T: Send + Sync + 'static>(rpc: &jsonrpsee::RpcModule<T>) -> Vec<JsonValue> {
    call(rpc, "z_listunspent", json!([])).await["result"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// A wallet whose only account is a key imported with `z_importkey` (kind K1), funded
/// with one Sapling note and synced. Returns the imported address too.
async fn imported_key_wallet(
    datadir: &tempfile::TempDir,
) -> (KeyStore, Database, TestChain, String) {
    let (keystore, db) = keystore_and_database_with_config(datadir, None, |_| {}).await;
    let params = *db.params();
    let key =
        zcash_keys::keys::sapling::spending_key(&[0x11; 32], params.coin_type(), AccountId::ZERO)
            .expect("valid key");
    let address = key.default_address().1;
    let chain = funded_chain(&params, &[&address]);
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let encoded = encode_extended_spending_key(
        zcash_keys::constants::hrp_sapling_extended_spending_key(params.network_type()),
        &key,
    );
    let imported = call(&rpc, "z_importkey", json!([encoded, "yes", FUNDED_AT])).await;
    assert_eq!(imported["error"], JsonValue::Null, "z_importkey succeeds");
    let scanned = run_initialize(&chain, &db).await;
    println!("REPRO582 fully scanned to {scanned:?}");
    (
        keystore,
        db,
        chain,
        Address::Sapling(Box::new(address)).encode(&params),
    )
}

/// R-0, the control: a seed account's Sapling note, funded the same way, is spent by
/// `z_sendmany` and the transaction reaches broadcast. If this fails, the harness, not
/// #582, is at fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r0_seed_account_spends_its_sapling_note() {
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
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let from = Address::Sapling(Box::new(address)).encode(&params);
    let notes = unspent(&rpc).await;
    assert_eq!(notes.len(), 1, "the funding note is visible");

    let r = call(
        &rpc,
        "z_sendmany",
        json!([from, [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, null, "FullPrivacy"]),
    )
    .await;
    let op = wait_for(&rpc, r["result"].as_str().expect("an operation id")).await;
    println!("REPRO582 R-0 operation: {op}");
    assert_eq!(op["status"], "success");
    assert_eq!(chain.broadcast().len(), 1, "one transaction broadcast");
}

/// R-1 (#582): a key imported with `z_importkey` receives a note that `z_listunspent`
/// reports, but `z_sendmany` from its address refuses before signing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1_z_sendmany_from_imported_key_fails() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db, chain, from) = imported_key_wallet(&datadir).await;
    let params = *db.params();
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let notes = unspent(&rpc).await;
    assert_eq!(notes.len(), 1, "the funding note is visible");

    let r = call(
        &rpc,
        "z_sendmany",
        json!([from, [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, null, "FullPrivacy"]),
    )
    .await;
    assert_eq!(
        r["error"],
        json!({"code": -5, "message": "Invalid from address, no payment source found for address."})
    );
    assert!(chain.broadcast().is_empty());
}

/// R-2 (#582): the same account through `z_sendfromaccount`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_z_sendfromaccount_from_imported_account_fails() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db, chain, _from) = imported_key_wallet(&datadir).await;
    let params = *db.params();
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let accounts = call(&rpc, "z_listaccounts", json!([])).await;
    let uuid = accounts["result"][0]["account_uuid"]
        .as_str()
        .expect("one account")
        .to_string();

    let r = call(
        &rpc,
        "z_sendfromaccount",
        json!([uuid, "sapling", [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, "FullPrivacy"]),
    )
    .await;
    assert_eq!(
        r["error"],
        json!({"code": -5, "message": "Account has no payment source."})
    );
    assert!(chain.broadcast().is_empty());
}

/// R-3 (#582): `pczt_create` builds a PCZT from the imported account, with no seed
/// hints, and `pczt_sign` leaves its Sapling spend unsigned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_pczt_from_imported_account_stays_unsigned() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db, chain, from) = imported_key_wallet(&datadir).await;
    let params = *db.params();
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);

    let created = call(
        &rpc,
        "pczt_create",
        json!([from, [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, "FullPrivacy"]),
    )
    .await;
    let pczt = created["result"]["pczt"]
        .as_str()
        .expect("a PCZT")
        .to_string();
    let inspected = super::pczt_inspect::call(&params, &pczt).expect("inspectable");
    let inspected = serde_json::to_value(&inspected).unwrap();
    println!("REPRO582 R-3 pczt_inspect: {inspected}");
    assert_eq!(inspected["signing_hints"], JsonValue::Null);
    // The payment, and the change split into the default number of notes. With more
    // outputs than spends or grace actions, ZIP 317 charges one marginal fee per output,
    // at the rate for a transaction mined in the block after the tip.
    let outputs = 1 + usize::from(
        crate::application::app_config()
            .note_management
            .target_note_count()
            .get(),
    );
    assert_eq!(
        inspected["sapling"]["outputs"].as_array().map(Vec::len),
        Some(outputs)
    );
    assert_eq!(
        inspected["fee_zat"],
        json!(
            zip317::marginal_fee(&params, BlockHeight::from_u32(TIP + 1)).into_u64()
                * u64::try_from(outputs).expect("few outputs")
        )
    );

    let signed = pczt_sign::call(
        &params,
        keystore.clone(),
        &pczt,
        Some("FullPrivacy".into()),
        Some(false),
    )
    .await
    .expect("non-strict signing returns");
    println!(
        "REPRO582 R-3 pczt_sign: sapling signed {}, unsigned {:?}",
        signed.sapling_signed, signed.unsigned_sapling
    );
    assert_eq!(
        (signed.sapling_signed, signed.unsigned_sapling),
        (0, vec![0])
    );
}

/// R-4 (#964): a seed account's Sapling spend through `pczt_create` cannot be proved,
/// because nothing sets the spend's proof generation key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r4_pczt_prove_fails_for_a_seed_account_sapling_spend() {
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
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);

    let created = call(
        &rpc,
        "pczt_create",
        json!([Address::Sapling(Box::new(address)).encode(&params), [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, "FullPrivacy"]),
    )
    .await;
    let pczt = created["result"]["pczt"]
        .as_str()
        .expect("a PCZT")
        .to_string();
    let proved = pczt_prove::call(&pczt).await;
    let error = proved.expect_err("proving fails");
    println!("REPRO582 R-4 pczt_prove: {error:?}");
    assert_eq!(error.code(), -25);
    assert!(error.message().contains("MissingProofGenerationKey"));
}

/// R-5: a migrated pre-v4.7.0 key (kind K4) records a derivation from the raw legacy
/// seed. `z_sendmany` looks that fingerprint up among mnemonics only, and fails with a
/// database error. The account is built as `migrate-zcashd-wallet` with #1037 builds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r5_z_sendmany_from_legacy_seed_key_fails() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    let legacy_seed = [0x22u8; 32];
    let legacy_fp = keystore
        .encrypt_and_store_legacy_seed(&SecretVec::new(legacy_seed.to_vec()))
        .await
        .unwrap();
    assert_eq!(legacy_fp, SeedFingerprint::from_seed(&legacy_seed).unwrap());
    let account_index = AccountId::try_from(3).unwrap();
    let key: ExtendedSpendingKey =
        zcash_keys::keys::sapling::spending_key(&legacy_seed, params.coin_type(), account_index)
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
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    assert_eq!(unspent(&rpc).await.len(), 1, "the funding note is visible");

    let r = call(
        &rpc,
        "z_sendmany",
        json!([Address::Sapling(Box::new(address)).encode(&params), [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, null, "FullPrivacy"]),
    )
    .await;
    assert_eq!(r["error"]["code"], -20);
    // The raw database error reaches the user, with the generic feedback banner appended.
    assert!(
        r["error"]["message"]
            .as_str()
            .expect("a message")
            .starts_with("Error: Query returned no rows")
    );
    assert!(chain.broadcast().is_empty());
}

/// R-6: a migrated post-v4.7.0 legacy child (kind K3), funded, is refused by the #1021
/// guard on `z_sendmany`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r6_z_sendmany_from_legacy_child_is_refused() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    let mnemonic_fp = keystore
        .encrypt_and_store_mnemonic(phrase([9; 32]), BackupStatus::Confirmed)
        .await
        .unwrap();
    let seed = keystore.decrypt_seed(&mnemonic_fp).await.unwrap();
    // Address the child from the same helper #1021's test uses, then fund it.
    let child_address = {
        let parent = zcash_keys::keys::sapling::spending_key(
            seed.expose_secret(),
            params.coin_type(),
            AccountId::try_from(super::super::utils::ZCASH_LEGACY_ACCOUNT).unwrap(),
        )
        .unwrap();
        ExtendedSpendingKey::from_path(&parent, &[zip32::ChildIndex::hardened(0)])
            .unwrap()
            .default_address()
            .1
    };
    let chain = funded_chain(&params, &[&child_address]);
    let bd = birthday(&chain).await;
    let (_, address) = super::super::testing::import_legacy_sapling_child(
        db.handle().await.unwrap().as_mut(),
        "zcashd legacy sapling 0",
        seed.expose_secret(),
        0,
        &bd,
    );
    assert_eq!(address, child_address);
    run_initialize(&chain, &db).await;
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    assert_eq!(unspent(&rpc).await.len(), 1, "the funding note is visible");

    let r = call(
        &rpc,
        "z_sendmany",
        json!([Address::Sapling(Box::new(address)).encode(&params), [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, null, "FullPrivacy"]),
    )
    .await;
    assert_eq!(
        r["error"],
        json!({"code": -4, "message": "Account-level key derivation is not supported for legacy Sapling child accounts."})
    );
}

/// Encodes a Sapling extended spending key as `z_importkey` takes it.
fn encode_key(params: &Network, key: &ExtendedSpendingKey) -> String {
    encode_extended_spending_key(
        zcash_keys::constants::hrp_sapling_extended_spending_key(params.network_type()),
        key,
    )
}

/// R-7: `z_exportviewingkey` on the address of a key imported with `z_importkey`
/// refuses it as "view-only", although the wallet holds its spending key and
/// `z_exportkey` returns that key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r7_z_exportviewingkey_refuses_imported_spending_key() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db, chain, from) = imported_key_wallet(&datadir).await;
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);

    let key = call(&rpc, "z_exportkey", json!([from])).await;
    assert_eq!(key["error"], JsonValue::Null, "the spending key is held");

    let viewing = call(&rpc, "z_exportviewingkey", json!([from])).await;
    assert_eq!(
        viewing["error"],
        json!({"code": -4, "message": "Cannot export viewing key for an imported view-only account"})
    );
}

/// How many fresh wallets R-8 builds. Each one gets new scanning-key hash maps, so the
/// tally shows whether the owner of the shared note depends on hash order, and whether
/// the second import's rescan moves a note the first account already holds.
const ATTRIBUTION_RUNS: usize = 10;

/// R-8 (D8, S-dup): a key A and its ZIP 32 internal key B = A.derive_internal() are
/// both imported. B's default address is A's change address (ZIP 32), so a note
/// paid there is visible to both accounts' scanning keys. Each run builds a fresh wallet,
/// alternating the import order, and records which account the wallet credits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_key_and_its_change_key_both_imported() {
    let mut tally = BTreeMap::<(&str, &str, &str), usize>::new();
    for run in 0..ATTRIBUTION_RUNS {
        let datadir = tempfile::tempdir().unwrap();
        let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
        let params = *db.params();
        let a = zcash_keys::keys::sapling::spending_key(
            &[0x33; 32],
            params.coin_type(),
            AccountId::ZERO,
        )
        .expect("valid key");
        let b = a.derive_internal().expect("a valid internal key");
        let change_of_a = a.to_diversifiable_full_viewing_key().change_address().1;
        assert_eq!(
            b.default_address().1,
            change_of_a,
            "B's default address is A's change address"
        );
        assert_eq!(
            b.to_diversifiable_full_viewing_key()
                .to_ivk(zip32::Scope::External)
                .to_repr(),
            a.to_diversifiable_full_viewing_key()
                .to_ivk(zip32::Scope::Internal)
                .to_repr(),
            "B's external IVK is A's internal IVK"
        );
        let chain = funded_chain(&params, &[&change_of_a]);
        let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
        let (order, keys) = if run % 2 == 0 {
            ("A then B", [&a, &b])
        } else {
            ("B then A", [&b, &a])
        };
        // Sync after each import: before a sync, the wallet's chain height is below the
        // funding height, and `z_importkey` refuses a start height above it.
        let mut uuid_of = BTreeMap::new();
        let mut owners = Vec::new();
        for key in keys {
            let r = call(
                &rpc,
                "z_importkey",
                json!([encode_key(&params, key), "yes", FUNDED_AT]),
            )
            .await;
            assert_eq!(r["error"], JsonValue::Null, "z_importkey succeeds");
            run_initialize(&chain, &db).await;
            let accounts = call(&rpc, "z_listaccounts", json!([])).await;
            for account in accounts["result"].as_array().expect("accounts") {
                let uuid = account["account_uuid"].as_str().expect("uuid").to_string();
                uuid_of
                    .entry(uuid)
                    .or_insert(if std::ptr::eq(key, &a) { "A" } else { "B" });
            }
            // Record who holds the note after this import's scan.
            let notes = unspent(&rpc).await;
            assert_eq!(
                notes.len(),
                1,
                "the note is credited to exactly one account"
            );
            owners.push(uuid_of[notes[0]["account_uuid"].as_str().expect("uuid")]);
        }
        assert_eq!(uuid_of.len(), 2, "two accounts");
        let notes = unspent(&rpc).await;
        let owner = uuid_of[notes[0]["account_uuid"].as_str().expect("uuid")];
        let internal = notes[0]["walletInternal"].as_bool().expect("flag");
        println!(
            "REPRO582 R-8 run {run} ({order}): owner after first import {}, final owner {owner}, walletInternal {internal}",
            owners[0]
        );
        *tally.entry((order, owners[0], owner)).or_default() += 1;
    }
    println!(
        "REPRO582 R-8 tally (import order, owner after first import, final owner) -> runs: {tally:?}"
    );
}

/// R-9: importing the Sapling key of one of the wallet's own seed
/// accounts creates no account, but stores the key in the standalone table, where
/// `z_exportkey` then finds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_importing_a_seed_accounts_own_sapling_key() {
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
    let sapling = usk.sapling().expect("a Sapling key").clone();
    let address = sapling.default_address().1;
    let chain = funded_chain(&params, &[]);
    let bd = birthday(&chain).await;
    db.handle()
        .await
        .unwrap()
        .as_mut()
        .create_account("seed", &seed, &bd, None)
        .unwrap();
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let encoded_address = Address::Sapling(Box::new(address)).encode(&params);

    let before = call(&rpc, "z_exportkey", json!([encoded_address])).await;
    let imported = call(
        &rpc,
        "z_importkey",
        json!([encode_key(&params, &sapling), "no"]),
    )
    .await;
    assert_eq!(imported["error"], JsonValue::Null, "z_importkey succeeds");
    let accounts = call(&rpc, "z_listaccounts", json!([])).await;
    assert_eq!(
        accounts["result"].as_array().map(Vec::len),
        Some(1),
        "no new account"
    );
    let stored = keystore
        .decrypt_standalone_sapling_key(&address)
        .await
        .expect("readable");
    println!("REPRO582 R-9 standalone row present: {}", stored.is_some());
    assert_eq!(stored.map(|k| k.to_bytes()), Some(sapling.to_bytes()));
    let after = call(&rpc, "z_exportkey", json!([encoded_address])).await;
    println!(
        "REPRO582 R-9 z_exportkey before: {}, after: {}",
        before["error"], after["error"]
    );
    assert_eq!(
        before["error"],
        json!({"code": -5, "message": "Wallet does not hold the spending key for this Sapling address"})
    );
    assert_eq!(after["result"], json!(encode_key(&params, &sapling)));
}

/// R-10: a key's viewing key is imported first with `z_importviewingkey`,
/// then its spending key with `z_importkey`. The second import finds the view-only
/// account, stores the key, and creates no account, so the account stays view-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r10_viewing_key_first_then_spending_key() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    let key =
        zcash_keys::keys::sapling::spending_key(&[0x44; 32], params.coin_type(), AccountId::ZERO)
            .expect("valid key");
    let address = key.default_address().1;
    let chain = funded_chain(&params, &[&address]);
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    #[allow(deprecated)]
    let extfvk = key.to_extended_full_viewing_key();
    let encoded_fvk = zcash_keys::encoding::encode_extended_full_viewing_key(
        zcash_keys::constants::hrp_sapling_extended_full_viewing_key(params.network_type()),
        &extfvk,
    );
    let viewing = call(
        &rpc,
        "z_importviewingkey",
        json!([encoded_fvk, "yes", FUNDED_AT]),
    )
    .await;
    assert_eq!(
        viewing["error"],
        JsonValue::Null,
        "z_importviewingkey succeeds"
    );
    // The key is already known, so "no" is the natural rescan choice (and "yes" with
    // a start height would be checked against the wallet's tip, which is not set yet).
    let spending = call(
        &rpc,
        "z_importkey",
        json!([encode_key(&params, &key), "no"]),
    )
    .await;
    assert_eq!(spending["error"], JsonValue::Null, "z_importkey succeeds");
    let accounts = call(&rpc, "z_listaccounts", json!([])).await;
    assert_eq!(
        accounts["result"].as_array().map(Vec::len),
        Some(1),
        "no second account"
    );
    run_initialize(&chain, &db).await;
    let notes = unspent(&rpc).await;
    assert_eq!(notes.len(), 1, "the funding note is visible");
    println!("REPRO582 R-10 is_watch_only: {}", notes[0]["is_watch_only"]);
    assert_eq!(notes[0]["is_watch_only"], true);
    assert!(
        keystore
            .decrypt_standalone_sapling_key(&address)
            .await
            .expect("readable")
            .is_some(),
        "the spending key is stored"
    );
    let r = call(
        &rpc,
        "z_sendmany",
        json!([Address::Sapling(Box::new(address)).encode(&params), [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, null, "FullPrivacy"]),
    )
    .await;
    println!("REPRO582 R-10 z_sendmany error: {}", r["error"]);
    assert_eq!(
        r["error"],
        json!({"code": -5, "message": "Invalid from address, no payment source found for address."})
    );
    assert!(chain.broadcast().is_empty());
}

/// R-11 (#1056): the state a wallet migrated before #1037 is left in (#838). A
/// Sapling spending key is stored in the standalone table, as the migration's secret sink
/// stores every `sapzkey`, but no account holds its viewing key. Its funds are invisible,
/// although the wallet holds the key and `z_exportkey` returns it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r11_stored_key_with_no_account_is_invisible() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    // A seed account, so the wallet has something to scan with, as a migrated wallet does.
    let seed_fp = keystore
        .encrypt_and_store_mnemonic(phrase([7; 32]), BackupStatus::Confirmed)
        .await
        .unwrap();
    let seed = keystore.decrypt_seed(&seed_fp).await.unwrap();
    let orphan =
        zcash_keys::keys::sapling::spending_key(&[0x55; 32], params.coin_type(), AccountId::ZERO)
            .expect("valid key");
    keystore
        .encrypt_and_store_standalone_sapling_key(&orphan)
        .await
        .unwrap();
    let address = orphan.default_address().1;
    let chain = funded_chain(&params, &[&address]);
    let bd = birthday(&chain).await;
    db.handle()
        .await
        .unwrap()
        .as_mut()
        .create_account("migrated", &seed, &bd, None)
        .unwrap();
    run_initialize(&chain, &db).await;
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let encoded = Address::Sapling(Box::new(address)).encode(&params);

    let notes = unspent(&rpc).await;
    println!("REPRO582 R-11 unspent notes: {}", notes.len());
    assert!(notes.is_empty(), "no account scans for the stored key");
    let key = call(&rpc, "z_exportkey", json!([encoded])).await;
    assert_eq!(key["error"], JsonValue::Null, "the key is held");
    let balances = call(&rpc, "z_getbalances", json!([])).await;
    println!("REPRO582 R-11 z_getbalances: {}", balances);
    let accounts = balances["result"]["accounts"].as_array().expect("accounts");
    assert_eq!(accounts.len(), 1, "the seed account only");
    assert_eq!(accounts[0]["total"], json!({"spendable": {"valueZat": 0}}));
    let send = call(
        &rpc,
        "z_sendmany",
        json!([encoded, [{"address": external_recipient(&params), "amount": SEND_ZEC}], 1, null, "FullPrivacy"]),
    )
    .await;
    println!("REPRO582 R-11 z_sendmany error: {}", send["error"]);
    assert_eq!(
        send["error"],
        json!({"code": -5, "message": "Invalid from address, no payment source found for address."})
    );
    assert!(chain.broadcast().is_empty());
}

/// The payment every send in these tests asks for, as the RPCs take it.
fn payment(params: &Network) -> JsonValue {
    json!([{"address": external_recipient(params), "amount": SEND_ZEC}])
}

/// The seed fingerprint and ZIP 32 path that each Sapling spend of `pczt` records. pczt
/// 0.11.0 keeps the field crate-private on its own types, so it is read through the
/// Verifier role, which hands out sapling-crypto's parsed bundle.
fn sapling_spend_paths(pczt: pczt::Pczt) -> Vec<Option<([u8; 32], Vec<u32>)>> {
    let mut paths = Vec::new();
    pczt::roles::verifier::Verifier::new(pczt)
        .expect("a valid PCZT")
        .with_sapling::<Infallible, _>(|bundle| {
            for spend in bundle.spends() {
                paths.push(spend.zip32_derivation().as_ref().map(|d| {
                    (
                        *d.seed_fingerprint(),
                        d.derivation_path().iter().map(|i| i.index()).collect(),
                    )
                }));
            }
            Ok(())
        })
        .expect("a parseable Sapling bundle");
    paths
}

/// The account-level ZIP 32 path m/32'/coin_type'/account' as hardened indices.
fn account_path(params: &Network, account: u32) -> Vec<u32> {
    [32, params.coin_type(), account]
        .into_iter()
        .map(|i| zip32::ChildIndex::hardened(i).index())
        .collect()
}

/// R-12 (K2): a migrated standalone Sapling key with no recorded derivation, built as
/// zcash_client_sqlite 0.24.0's zewif importer builds one (`zewif.rs:1583-1606`: a
/// Sapling-only UFVK from the extended FVK, `Spending { derivation: None }`, provenance
/// `zcashd_sapling_key`), its key stored as Zallet's migration sink stores every `sapzkey`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r12_migrated_standalone_key_without_derivation_fails_like_k1() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    let key =
        zcash_keys::keys::sapling::spending_key(&[0x13; 32], params.coin_type(), AccountId::ZERO)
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
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    let notes = unspent(&rpc).await;
    assert_eq!(notes.len(), 1, "the funding note is visible");
    println!("REPRO582 R-12 is_watch_only: {}", notes[0]["is_watch_only"]);

    let from = Address::Sapling(Box::new(address)).encode(&params);
    let sendmany = call(
        &rpc,
        "z_sendmany",
        json!([from, payment(&params), 1, null, "FullPrivacy"]),
    )
    .await;
    let accounts = call(&rpc, "z_listaccounts", json!([])).await;
    let uuid = accounts["result"][0]["account_uuid"]
        .as_str()
        .expect("one account")
        .to_string();
    let fromaccount = call(
        &rpc,
        "z_sendfromaccount",
        json!([uuid, "sapling", payment(&params), 1, "FullPrivacy"]),
    )
    .await;
    println!(
        "REPRO582 R-12 z_sendmany: {}; z_sendfromaccount: {}",
        sendmany["error"], fromaccount["error"]
    );
    assert_eq!(
        sendmany["error"],
        json!({"code": -5, "message": "Invalid from address, no payment source found for address."})
    );
    assert_eq!(
        fromaccount["error"],
        json!({"code": -5, "message": "Account has no payment source."})
    );
    assert!(chain.broadcast().is_empty());
}

/// R-13 (D4, K3): #1021's guard refuses a legacy child account at
/// `pczt_create` and at `z_sendfromaccount`. Below the guard, `create_pczt_from_proposal`,
/// called as `build_pczt` calls it, records for the spend the path m/32'/coin'/0x7FFFFFFF'
/// under the mnemonic's fingerprint: the parent key's path, not the child key's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r13_legacy_child_pczt_is_refused_and_its_native_path_names_the_parent() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    let mnemonic_fp = keystore
        .encrypt_and_store_mnemonic(phrase([9; 32]), BackupStatus::Confirmed)
        .await
        .unwrap();
    let seed = keystore.decrypt_seed(&mnemonic_fp).await.unwrap();
    let legacy_account = super::super::utils::ZCASH_LEGACY_ACCOUNT;
    let parent = zcash_keys::keys::sapling::spending_key(
        seed.expose_secret(),
        params.coin_type(),
        AccountId::try_from(legacy_account).unwrap(),
    )
    .unwrap();
    let child = ExtendedSpendingKey::from_path(&parent, &[zip32::ChildIndex::hardened(0)]).unwrap();
    let chain = funded_chain(&params, &[&child.default_address().1]);
    let bd = birthday(&chain).await;
    let (account_id, address) = super::super::testing::import_legacy_sapling_child(
        db.handle().await.unwrap().as_mut(),
        "zcashd legacy sapling 0",
        seed.expose_secret(),
        0,
        &bd,
    );
    assert_eq!(address, child.default_address().1);
    run_initialize(&chain, &db).await;
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    assert_eq!(unspent(&rpc).await.len(), 1, "the funding note is visible");

    let from = Address::Sapling(Box::new(address)).encode(&params);
    let refusal = json!({"code": -4, "message": "Account-level key derivation is not supported for legacy Sapling child accounts."});
    let created = call(
        &rpc,
        "pczt_create",
        json!([from, payment(&params), 1, "FullPrivacy"]),
    )
    .await;
    let accounts = call(&rpc, "z_listaccounts", json!([])).await;
    let uuid = accounts["result"][0]["account_uuid"]
        .as_str()
        .expect("one account")
        .to_string();
    let sent = call(
        &rpc,
        "z_sendfromaccount",
        json!([uuid, "sapling", payment(&params), 1, "FullPrivacy"]),
    )
    .await;
    println!(
        "REPRO582 R-13 pczt_create: {}; z_sendfromaccount: {}",
        created["error"], sent["error"]
    );
    assert_eq!(created["error"], refusal);
    assert_eq!(sent["error"], refusal);

    // Below the guard: what zcash_client_backend records for this account's spend.
    let pczt = {
        let mut handle = db.handle().await.unwrap();
        let account = handle
            .as_ref()
            .get_account(account_id)
            .unwrap()
            .expect("the account");
        let amounts: Vec<AmountParameter> = serde_json::from_value(payment(&params)).unwrap();
        let proposal = propose_and_check(
            handle.as_mut(),
            &params,
            account.id(),
            build_request(&amounts).unwrap(),
            parse_privacy_policy(Some("FullPrivacy")).unwrap(),
            confirmations_policy_for_minconf(Some(1)).unwrap(),
            &spend_policy_for(&Address::Sapling(Box::new(address))),
        )
        .expect("a proposal");
        create_pczt_from_proposal::<_, _, Infallible, _, Infallible, _>(
            handle.as_mut(),
            &params,
            &SystemClock,
            &mut UnwrapErr(SysRng),
            account.id(),
            OvkPolicy::Sender,
            &proposal,
            None,
            BundlePadding::DEFAULT,
        )
        .map_err(|e| e.to_string())
        .expect("a PCZT")
    };
    let paths = sapling_spend_paths(pczt);
    let parent_is_owner = parent.to_diversifiable_full_viewing_key().to_bytes()
        == child.to_diversifiable_full_viewing_key().to_bytes();
    println!(
        "REPRO582 R-13 native Sapling spend paths: {paths:?}; parent path {:?}; key at that path is the account's: {parent_is_owner}",
        account_path(&params, legacy_account)
    );
    assert_eq!(
        paths,
        vec![Some((
            mnemonic_fp.to_bytes(),
            account_path(&params, legacy_account)
        ))]
    );
    assert!(
        !parent_is_owner,
        "the parent key does not own the child's note"
    );
}

/// R-14 (D4, K4): a pre-v4.7.0 key's account records a derivation from
/// the raw legacy seed (as in R-5). `pczt_create` accepts it, and its signing hints name
/// the legacy seed; the spend's native path is m/32'/coin'/k' under the legacy seed's
/// fingerprint. `pczt_sign` cannot read that seed and leaves the spend unsigned;
/// `z_sendfromaccount` fails as `z_sendmany` does in R-5.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r14_legacy_seed_key_pczt_names_a_seed_the_signer_cannot_read() {
    let datadir = tempfile::tempdir().unwrap();
    let (keystore, db) = keystore_and_database_with_config(&datadir, None, |_| {}).await;
    let params = *db.params();
    let legacy_seed = [0x22u8; 32];
    let legacy_fp = keystore
        .encrypt_and_store_legacy_seed(&SecretVec::new(legacy_seed.to_vec()))
        .await
        .unwrap();
    let k = 3;
    let account_index = AccountId::try_from(k).unwrap();
    let key: ExtendedSpendingKey =
        zcash_keys::keys::sapling::spending_key(&legacy_seed, params.coin_type(), account_index)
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
    let (rpc, _writer) = rpc_module(&db, &keystore, &chain);
    assert_eq!(unspent(&rpc).await.len(), 1, "the funding note is visible");

    let from = Address::Sapling(Box::new(address)).encode(&params);
    let created = call(
        &rpc,
        "pczt_create",
        json!([from, payment(&params), 1, "FullPrivacy"]),
    )
    .await;
    let pczt = created["result"]["pczt"]
        .as_str()
        .expect("a PCZT")
        .to_string();
    let inspected =
        serde_json::to_value(super::pczt_inspect::call(&params, &pczt).expect("inspectable"))
            .unwrap();
    let paths =
        sapling_spend_paths(super::pczt_common::decode_pczt_base64(&pczt).expect("decodable"));
    println!(
        "REPRO582 R-14 signing hints: {}; native Sapling spend paths: {paths:?}",
        inspected["signing_hints"]
    );
    assert_eq!(
        inspected["signing_hints"],
        json!({"seed_fingerprint": legacy_fp.to_string(), "account_index": k})
    );
    assert_eq!(
        paths,
        vec![Some((legacy_fp.to_bytes(), account_path(&params, k)))]
    );

    let signed = pczt_sign::call(
        &params,
        keystore.clone(),
        &pczt,
        Some("FullPrivacy".into()),
        Some(false),
    )
    .await
    .expect("non-strict signing returns");
    let accounts = call(&rpc, "z_listaccounts", json!([])).await;
    let uuid = accounts["result"][0]["account_uuid"]
        .as_str()
        .expect("one account")
        .to_string();
    let sent = call(
        &rpc,
        "z_sendfromaccount",
        json!([uuid, "sapling", payment(&params), 1, "FullPrivacy"]),
    )
    .await;
    println!(
        "REPRO582 R-14 pczt_sign: sapling signed {}, unsigned {:?}; z_sendfromaccount: {}",
        signed.sapling_signed, signed.unsigned_sapling, sent["error"]
    );
    assert_eq!(
        (signed.sapling_signed, signed.unsigned_sapling),
        (0, vec![0])
    );
    assert_eq!(sent["error"]["code"], -20);
    assert!(
        sent["error"]["message"]
            .as_str()
            .expect("a message")
            .starts_with("Error: Query returned no rows")
    );
    assert!(chain.broadcast().is_empty());
}

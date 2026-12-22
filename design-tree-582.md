# Spending from a standalone Sapling key: design tree for zallet#582

Pinned versions:
- Zallet `main` 85782e5;
- zcash_client_backend 0.26.0 and zcash_client_sqlite 0.24.0;
- zcash_keys 0.18.1, zcash_primitives 0.32.1, sapling-crypto 0.10.0, pczt 0.11.0;
- zcashd v6.20.0;
- ZIPs at a2273ec.

Evidence grades:
- [M] measured, by a unit test listed in Appendix A;
- [C] code at the pinned version;
- [S] a ZIP or the protocol specification;
- [V] another credible published source, such as official documentation;
- [D] a maintainer's stated direction.

Each node gives its evidence, the options, a recommendation, and the test that shows it.

## 0. Root

**What must work:** a send from any account whose Sapling spending key Zallet holds but cannot derive from a mnemonic seed.

| Kind | How it arises | Derivation stored | Today [M] |
|---|---|---|---|
| K0 | seed account | mnemonic seed, account index | sends (R-0) |
| K1 | `z_importkey` | none | `z_sendmany` -5 "Invalid from address, no payment source found for address." (R-1); `z_sendfromaccount` -5 "Account has no payment source." (R-2); `pczt_sign` signs 0 of 1 spends (R-3) |
| K2 | `migrate-zcashd-wallet`, standalone key | none | `z_sendmany` -5 and `z_sendfromaccount` -5, as K1 (R-12) |
| K3 | migration, zcashd ≥ v4.7.0 legacy child | mnemonic seed, 0x7FFFFFFF, child index | -4 "Account-level key derivation is not supported for legacy Sapling child accounts." from `z_sendmany` (R-6), `pczt_create` and `z_sendfromaccount` (R-13) |
| K4 | migration, zcashd < v4.7.0 | legacy seed, account index | -20 "Error: Query returned no rows" plus the feedback banner from `z_sendmany` (R-5) and `z_sendfromaccount`; `pczt_sign` signs 0 of 1 spends (R-14) |

Not in scope:
- view-only accounts with no key;
- a key stored with no account (that is the repair path, #1056; R-11 shows the state).

## D1. How the key is found

**Evidence:**
- The standalone Sapling key table is keyed by the key's DFVK. The column is `dfvk BLOB NOT NULL UNIQUE` (`zallet-core/src/components/keystore/db.rs`) [C].
- The existing `decrypt_standalone_sapling_key(addr)` reads every row and returns the first whose DFVK decrypts the address's diversifier, in either scope, with no ordering [C `keystore.rs:1047-1108`].
- A key B = A.derive_internal() has as its default address A's change address [S ZIP 32 §Sapling internal key derivation; M R-8 asserts it]. So when both rows are stored, one address matches two rows.
- Both rows are stored routinely:
  - zcashd keeps a unified account's Sapling key and its change key as two Sapling keys [C zcashd `wallet.cpp:578-599`];
  - the migration stores every Sapling key it is given (#1037).

**Options:**
- (a) Look up by the account's own Sapling DFVK: one exact row, found through the index.
- (b) Reuse the address lookup: ambiguous in the graph above, and `z_sendfromaccount` has no address to pass.

**Recommendation:** (a). This is one new crate-private keystore method. It keeps the existing check that the decrypted key reproduces the DFVK it is stored under. The address lookup stays for `z_exportkey`, which is given an address.

**Tests:**
- P-lookup: for generated key graphs and any import order, the lookup returns the key whose DFVK is the one asked for, or none.
- P-reproduce: swapped ciphertexts are refused, never returned as the other key.

## D2. Which accounts take this path

**Evidence:**
- K0 derives from the mnemonic seed (`z_send_many.rs:200-218`) [C].
- K4's derivation names the legacy seed, which `decrypt_seed` does not hold. That gives the raw SQL error [M R-5].
- K3 is refused by #1021's guard [M R-6].
- Every K1 account has a row: `z_importkey` writes the key and the account in one transaction (`import_key.rs:186-221`) [C].
- Every migrated K2–K4 account has a row: #1037's sink stores each Sapling key (`keystore/zewif.rs:198-222` at #1037's head) [C].

**Options:**
- (a) By kind. A derivation that names a mnemonic seed at an account-level index derives as today (K0). Every other spending account (K1–K4) uses the row found by D1.
- (b) The row first for every account, the seed as a fallback.
- (c) Derive K3 and K4 from their seeds: the child path for K3, and m/32'/coin'/k' of the legacy seed for K4.

**Recommendation:** (a).
- K0 is unchanged.
- K1–K4 share one rule and need no new derivation code.
- (c) would add two derivations that must match zcashd's paths, for keys the table already holds.
- For K3, the change replaces #1021's refusal on the send paths only. The guard stays where it protects account-level derivation.

**Edge populations:** a wallet with no mnemonic, holding only imported keys, must be able to send. Today nothing on this path needs a seed, and it must stay that way.

**Tests:**
- R-1, R-2, R-5 and R-6 inverted: success and exactly one broadcast.
- A K1 send in a wallet with no mnemonic, one with one seed, and one with two.

## D3. Where signing happens

**Evidence:**
- `create_proposed_transactions` takes a `UnifiedSpendingKey`. It checks only that the key's UFVK names a wallet account, not the account's purpose (zcash_client_backend `data_api/wallet.rs:2184-2186`) [C].
- It gives the builder `[extsk, extsk.derive_internal()]` (:3637-3645), so notes in both scopes are spendable [C].
- `UnifiedSpendingKey::from_parts(None, Some(extsk), None)` builds a Sapling-only key (zcash_keys `keys.rs:336-350`) [C]. Its UFVK's only item is the Sapling one, which a K1–K4 account's UFVK holds.

**Options:**
- (a) A Sapling-only key through the same build path as K0.
- (b) A separate Sapling builder in Zallet.
- (c) A new librustzcash API.

**Also relevant:**
- #735 (open; NACKed in review on 2026-09-23 and 2026-11-26) moves "resolve the derivation, decrypt, derive the USK" for every send path into one helper, `payments::spending_key_for_account`. Its body notes that imported accounts with no derivation "hard-fail earlier".
- zcash/librustzcash#3058 and zcash/librustzcash#3027 (open) would replace the account purpose with a caller-supplied spend authority per pool. Under that, Zallet would state "Sapling authority for this account" exactly when its keystore holds the key.

**Recommendation:** (a). Nothing is missing upstream.
- The resolution lives in one helper that every send path calls, so the K1–K4 rule exists once. #582 adds that helper and lands on its own: the lookup needs only the keystore and the account's DFVK (D1). #735 (open) changes the same send-path lines, so whichever of the two merges second rebases onto the other. The rule maps one to one onto a spend-authority API later.
- Ordering follows #708: read under the wallet handle, release it, then use the keystore.
- Following #934: decrypt once per proposal.
- **Writes:** none. The atomicity questions do not arise.

**Tests:**
- P-account-key: the key built for an account has that account's Sapling DFVK.
- P-scope: a received note and a change note are both spent.

## D4. The PCZT path: naming the key, and proving

**Evidence:**
- `pczt_create` records `zallet.v1.seed_fingerprint` and `zallet.v1.account_index` for every account with a derivation, whatever kind (`pczt_create.rs:290-299`) [C].
- `pczt_sign` derives a key from those two fields (`pczt_sign.rs:230-260`) [C].
- A K1 PCZT has no hints, and nothing is signed [M R-3].
- zcash_client_backend writes each spend's ZIP 32 path only for accounts with a derivation. The path is always m/32'/coin'/account': the legacy address index is read nowhere outside its accessor (`data_api/wallet.rs:3968, 4246-4280`; `data_api.rs:641-676`) [C].
- #1021's guard refuses K3 in `build_pczt`, because "both native PCZT derivation metadata and Zallet signing hints currently assume account-level ZIP 32 derivation" (`pczt_create.rs:190-194`) [C]. Its description leaves "actual spending support for standalone Sapling keys" to #582.
- **K3** [M R-13]: `pczt_create` and `z_sendfromaccount` answer -4. Below the guard, zcash_client_backend records m/32'/coin'/0x7FFFFFFF' under the mnemonic's fingerprint for the spend. That is the parent key's path, not the key that owns the note. The seed hints would name the same parent (account index 0x7FFFFFFF) [C].
- **K4** [M R-14]: `pczt_create` succeeds. Its seed hints name the legacy seed, which the keystore holds only among legacy seeds. `pczt_sign` signs 0 of 1 spends; `z_sendfromaccount` answers -20. The spend's path is m/32'/coin'/k' under the legacy seed's fingerprint, the path the key was derived at. zewif-zcashd 0.1.0-rc.9, #1037's version, records a derivation only after re-deriving the key from it (`migrate/accounts.rs:488-523`) [C].
- ZIP 374 defines a spend's `zip32_derivation` as "the ZIP 32 derivation path at which the spending key can be found for the note being spent" [S `zip-0374.md:1422-1425`]. It reserves proprietary fields for internal processes [S `zip-0374.md:2492-2514`].
- The pczt crate's Redactor can remove a spend's path (`clear_zip32_derivation`, pczt 0.11.0 `roles/redactor/sapling.rs:184-190`) [C].
- ZIP 32 defines a Sapling FVK fingerprint that "MAY be used to uniquely identify" a key [S `zip-0032.rst:807-815`].
- `pczt_prove` fails today for every Sapling spend, K0 included (#964) [M R-4].

**Options for naming the key:**
- (a) A new `zallet.v1.*` hint holding the account's Sapling FVK fingerprint. The signer looks the key up in the keystore.
- (b) The account UUID, which ties the PCZT to one wallet database.
- (c) No hint.

**Recommendation:** (a), versioned as the existing hints are. A PCZT made before the change carries no hint and is handled as today. An older Zallet ignores the new field.

**Rule for K3 and K4: one way to name the key, and only one that leads to it.**

K3 and K4 record a derivation, so today's code would give their PCZTs seed hints and a native path as well as the new hint. For K3 both name the parent key. For K4 the seed hints name the legacy seed, which the keystore holds only among legacy seeds (R-14).

- (a) **By D2's classification.**
  - `pczt_create` writes the seed hints only for accounts that D2 sends from the seed (K0), and the new hint only for K1–K4.
  - A native path stays only where it leads to the spend's key: K0 and K4 as written; K3's is removed with the Redactor.
  - When the new hint is present, `pczt_sign` takes the key from it alone and does not read the seed hints. Otherwise it behaves as today.
- (b) As (a), but K3's path is corrected to m/32'/coin'/0x7FFFFFFF'/i' rather than removed: in Zallet with the Updater, or upstream, where zcash_client_backend holds the index and drops it. ZIP 374 allows any path. sapling-crypto's `extract_account_index` returns `None` for a four-element path, so code that reads the account from the path would need to handle it.
- (c) Keep #1021's guard in `pczt_create`. K3 then never gets a PCZT, so `z_sendfromaccount` and the offline flow stay unavailable for K3.
- (d) Write both kinds of hint, seed hints first. For K3 the seed hints name the parent key; for K4 they name a seed the keystore holds only among legacy seeds (R-14).

**Recommendation:** (a) [C][M R-13, R-14][S ZIP 374]. It is the D2 rule applied to the PCZT, with one new branch in `pczt_create` and one in `pczt_sign`. (b) suits a librustzcash report about the dropped index, separate from #582.
- What only a fix can show stays [C]: the hints `pczt_create` would write for K3 once the guard is lifted (`pczt_create.rs:290-299`).

**Options for proving:** `z_sendfromaccount` builds through this path, so it also needs #964. #964's fix sets each spend's proof generation key from the account's spending key, choosing the internal key for a change note. For K1–K4, that key is the one D1 finds. #964 describes the choice: the internal key when `Spend::verify_nullifier` succeeds with the internal full viewing key. Zallet can make it with the APIs it locks; the check is public in sapling-crypto 0.10.0 (`pczt/verify.rs:63-67`) [C]. #964 leaves open whether the standalone `pczt_prove` RPC may decrypt keys at all; that question covers K1–K4 too.
- (i) Fix #964 alongside #582's PCZT half.
- (ii) Fix #964 in a PR of its own, landing before the PCZT half.
- (iii) Build `z_sendfromaccount` for K1–K4 without a PCZT.

**Recommendation:** (i): nobody is assigned to #964, and the PCZT half cannot prove a Sapling spend without it [M R-4]. One PR carries the `z_sendmany` half, the PCZT half and #964's fix; it can be split if the maintainers prefer. (iii) gives a second build path to maintain.

**Tests.** Signing needs #964's key too. The pczt Signer checks each Sapling spend against the spend's proof generation key before it signs, and stops when the key is unset (pczt 0.11.0 `roles/signer/mod.rs:894-904`; sapling-crypto 0.10.0 `pczt/verify.rs:29-47, 63-67`) [C]; `create_pczt_from_proposal` sets the key only on dummy spends (#964). So each signing test below first sets every spend's proof generation key from the key that owns the spend, as #964's fix will. The key the signer picks is then the only thing that decides the result.
- F-parse: arbitrary hint bytes never panic and either round-trip or are refused with a typed error.
- F-old: a PCZT without the new hint is unchanged. R-14's K4 PCZT, made by today's code, still signs nothing and never gives -20.
- T-foreign: of two spends, only the one whose key the wallet holds is signed.
- T-k3-pczt (R-13 inverted): a K3 PCZT carries the new hint, no seed hints and no native path; `pczt_sign` signs its spend.
- T-k4-pczt (R-14 inverted): a K4 PCZT carries the new hint and no seed hints; its spend is signed; `z_sendfromaccount` does not answer -20.
- P-path: for generated seeds and account indexes of every kind K0–K4, a native path in a `pczt_create` PCZT, re-derived from the seed it names, gives the account's Sapling viewing key; K1–K4 PCZTs carry no seed hints.
- T-precedence: two PCZTs, each carrying both kinds of hint.
  - The spend is a `z_importkey` account's. The new hint names its key; the seed hints name the wallet's mnemonic at account 0, a seed account that does not own the spend. Expected: signed. Today's code derives account 0's key from the seed hints, and the Signer refuses it (sapling-crypto 0.10.0 `pczt/signer.rs:24-34`) [C]. So the test fails on the base, and against a signer that reads the seed hints first.
  - The spend is a seed account's. The seed hints name its key; the new hint names another key the wallet holds. Expected: left unsigned, and -25 with `strict`. Today's code signs it from the seed hints, so the test fails on the base, and against a signer that falls back to the seed hints.
- R-3 inverted, with #964's fix.

## D5. Change address and outgoing viewing key

**Evidence:**
- **zcash_client_backend:** change goes to the account's internal address (`wallet.rs:3270-3279`). Outputs to others use the external OVK, and change gets none (`:3026-3035`) [C].
- **Scanning:** Zallet watches both scopes of every account with a Sapling key (zcash_client_backend `scanning.rs:399-401`) [C]. R-8 shows a note in the internal scope credited and listed [M].
- **zcashd:** legacy and imported Sapling change goes back to the source address, marked internal and encrypted to the internal OVK (`wallet_tx_builder.cpp:283, 327-339, 537, 1032-1036`) [C].
- **zcashd's keystore** watches only the external IVK of a Sapling key (`keystore.cpp:178-211`) [C].
- **ZIP 32** derives an internal spending key from any external spending key: "We also need to be able to derive the corresponding internal spending key if we have the external spending key" [S `zip-0032.rst:328-330`]. Its sentence "This method of deriving internal keys is applied to external keys that are children of the Account level" (`:380-381`) says where ZIP 32 uses the method; it sets no limit. Keys given to `z_importkey` can sit at any depth, and their internal keys are defined [S].

**Options:**
- (a) The internal address, as for every other Zallet account.
- (b) The source address, as zcashd does. This needs a change-address override in zcash_client_backend.

**Recommendation:** (a) [C][S]. One change rule for all accounts, and no upstream change.

**Cost:**
- If the key is exported and imported into zcashd, zcashd will not see the change notes. That belongs in the book next to `z_exportkey`.
- A change note can be credited to another account that holds the internal spending key itself. With a key and its change key both imported, the owner of the change note varies [M R-8]. A seed account's change key imported with `z_importkey` and a rescan took the seed account's change note in 11 of 24 test wallets [M V-2]. (b) would not avoid this for seed accounts, so the remedy is D8's import rule, not the change address.

**Test:** P-scope. The integration test spends the change note a second time.

## D6. Splitting change for Sapling-only accounts

**Evidence:**
- The default note management splits change into up to 4 notes of at least 1,000,000 zat (`config.rs:740-757`) [C].
- A 0.01 ZEC send from a 0.99985 ZEC note gives 5 Sapling outputs and a 25,000 zat fee [M R-3].
- After NU8, each extra Sapling note costs one more Sapling spend to move out of Sapling [S ZIP 219]. ZIP 317 counts the larger of a transaction's Sapling spends and outputs, and a Sapling bundle with a spend is padded to 2 outputs, so moving R-3's four change notes out in one transaction costs 2,000 zat more than moving one note, at 1,000 zat an action, ZIP 317's marginal fee from its Revision 2, which starts before NU8 [S ZIP 317][C sapling-crypto `builder.rs:38-40, 96-108`; zcash_client_backend `data_api/wallet/input_selection.rs:1683-1687`, `fees/common.rs:460-472`; zcash_primitives 0.32.1 `zip317.rs:30-38, 76-85, 401-410`]. R-3 runs below Revision 2's testnet height, 4,465,026, so the fee above is 5 × 5,000 zat [S ZIP 317][M R-3].

**Options:**
- (a) Keep the split.
- (b) Send Sapling-only accounts their change as one note.

**Recommendation:** (b). It is a small rule in the proposal step, so it is a question for the maintainers.

**Test:** a unit test on the proposal: one change output for a K1 account, unchanged for K0.

## D7. A locked wallet

**Recommendation:** K1–K4 follow the same lock rules as seed accounts. A locked wallet answers -13 (`WalletUnlockNeeded`, `server/error.rs:65`) [C].

**Test:** K1 `z_sendmany` with the wallet locked returns -13 and broadcasts nothing.

## D8. Key graphs

**Why the owner varies** [C][V]. Two steps set a received note's account, and zcash_client_sqlite overwrites the account of a note it already holds (`wallet/sapling.rs:419-430`) [C].
- **Block scanning.** zcash_client_backend hands the note decryptor every account's incoming viewing keys in the iteration order of a std `HashMap` (`scanning.rs:378-412`; `scanning/full.rs:163-168`; `scan.rs:511-519`). The first key that decrypts a note names its account (`scan.rs:62-75`; zcash_note_encryption 0.5.1 `batch.rs:93-101`). The decryptor builds that map when it starts and when its keys are reloaded (zcash_client_backend `sync/decryptor.rs:362, 446-449`) [C].
- **Enhancement.** Every transaction a scan finds is queued for retrieval (zcash_client_backend `data_api/ll/wallet.rs:456-466`), and Zallet stores it again with `decrypt_and_store_transaction` (`sync.rs:1382-1398`), as it stores mempool transactions (`sync.rs:1089`). That call builds a new map for each transaction and stores a match for every account that decrypts the note, in the map's order, so the last one names the account (zcash_client_backend `data_api/wallet.rs:291-304`, `decrypt.rs:191-241`, `data_api/ll/wallet.rs:1176-1190, 1482-1525`; zcash_client_sqlite `wallet.rs:2050-2068`) [C].

A std `HashMap` "is randomly seeded" and visits keys "in arbitrary order" [V Rust standard library documentation, `HashMap`]. So when two accounts share an incoming viewing key, either can be credited, and a later scan or retrieval can move the note. The tests below run Zallet's start-up sync once per scan, each time with a new decryptor, and do not run enhancement: their counts are for block scanning alone.

**S-dup: a key and its own change key are both imported** [M R-8].
- Two accounts are created, and the shared note is listed once.
- Which account is credited varies between wallets built the same way, whatever the import order: of 27 wallets, 10 credit A as change and 17 credit B, and A was credited in 5 wallets in each order (of 14 with A imported first, of 13 with B first).
- The second import's rescan moves a note the first account already holds: in 11 of the 20 wallets where the owner was recorded after each import, the note left the first account for the second.
- Both accounts hold spending keys, so once #582 lands either can sign for the note, since B's key is A's internal key [S ZIP 32; C D3].

**A seed account's change key imported** [M V-2]. Given a seed account's Sapling internal spending key, `z_importkey` with a rescan took the note at the seed account's change address in 11 of 24 wallets (three sets of 8: 4, 3 and 4). Until #582 lands, the new account cannot spend it.

**S-view: a viewing key imported view-only, and its internal key imported to spend** [M V-1]. B is A's internal key, imported with `z_importkey`; A's viewing key is imported with `z_importviewingkey`; a note pays B's address, which is A's change address. The view-only account held the note in 17 of 24 wallets (three sets of 8: 6, 6 and 5), 9 of 12 with the viewing key imported first and 8 of 12 with the spending key first. B then answers -4 "Insufficient balance" where A is credited, and -5 where B is. #582 does not change the first, because the account credited has no spending key.

**Recommendation:** not in #582. One import rule, in a design issue of its own, which must first settle the open points listed after this rule. The rule's starting point:
- No path that creates an account may create one that shares an incoming viewing key, external or internal, with an existing account: `z_importkey`, `z_importviewingkey`, `z_getnewaccount`, `z_recoveraccounts` and the migration, in both directions, seed accounts' keys included. The comparison is on the 32-byte Sapling IVK that trial decryption uses, for both scopes (zcash_client_backend `scanning.rs:398-410`, `decrypt.rs:199-205`) [C]. zcash_client_sqlite compares only the external incoming viewing key when it adds an account (`wallet.rs:491-497, 2191-2242`; zcash_keys 0.18.1 `keys.rs:1559-1573`) [C], so the internal half is new.
- Of two imports that share a key, the later one is refused, so which account holds the shared notes follows the import order, by design. With B, A's change key: A then B keeps A, and B's own change addresses then go unwatched; A's account does not spend from them in any case, since zcash_client_backend signs with A's key and its internal key only (`data_api/wallet.rs:3637-3645`) [C]. B then A keeps B and refuses A, so A's external addresses go unwatched: open point 5. Today one order does not fix the owner: with A imported before its internal key B, the owner after B's import was A in 3 of 6 wallets and B in 3, and a rescan for an unrelated import moved it in 5 of 6 [M W-1].
- A refused import stores nothing: no account and no key. Today's re-import path does store a key. When `z_importkey` finds an account with the key's own viewing key, it stores the key and creates no account (`import_key.rs:146-150, 189-214`) [C], as R-9 and R-10 show [M]. A refusal must not reuse that path: a key stored with no account is the state #1056 repairs (R-11) [M].
- One exception, a spending key that follows a view-only account, is a design choice below.
- It is the same kind of check as #1012's shared-component check, and as the repair path's rule that no two accounts watch the same viewing key (#1056, point 2).

**Open points for the rule's design issue** [C], each a design choice:
1. **Exact re-imports.** Today `z_importkey` stores a key it already holds again and reloads the decryptor, so a re-import repairs an account the sync engine never loaded (`import_key.rs:186-226`), and `z_importviewingkey` answers success for a view-only match without storing anything (`import_viewing_key.rs:118-136`). In the rule, an import is a re-import when an existing account has the identical full viewing key and the import adds nothing that account cannot already do: a viewing key, or a spending key for an account that already spends. A re-import leaves the accounts unchanged. A spending key whose full viewing key is a view-only account's is not a re-import: it is the upgrade below, R-10's case. Any other key that shares an incoming viewing key is a collision under the rule. Today a key that differs only in its outgoing viewing key is treated as already imported, though its change keys differ (ZIP 32 hashes the outgoing viewing key into them; sapling-crypto `zip32.rs:86-115`).
2. **How the upgrade below is done,** in one transaction whichever way (AGENTS.md's four questions):
   - notes already stored: zcash_client_sqlite rebuilds a note's address from the account's UFVK and the stored scope (`wallet/sapling.rs:108-117`), so a viewing key changed under stored notes must give each note the address it was received at, or those notes must be rewritten or dropped, and the same holds for the addresses the account recorded;
   - a replacement's birthday: `z_importkey` with rescan "no" puts the birthday at the tip (`import_key.rs:166-175`), and `z_getnewaccount` puts it above the scanned height (`get_new_account.rs:53-56, 92-99`), so to be sure of finding the notes the view-only account found, the replacement rescans from that account's birthday (a retrieval still pending may find some of them, by the enhancement step above);
   - the running sync: the decryptor finishes queued blocks with the keys it had before a reload (zcash_client_backend `sync/decryptor.rs:443-449`), a note stored for an account that no longer exists is an error (zcash_client_sqlite `wallet/sapling.rs:389`), and the steady-state sync stops Zallet on any error (`sync.rs:19`);
   - whether `delete_account`'s cascade runs on Zallet's pooled connections is not established: Zallet does not set `PRAGMA foreign_keys`, and zcash_client_sqlite sets it on the migration's connection only (`wallet/init.rs:659, 707`).
3. **Existing accounts the arriving key does not fully cover.** Nothing removes an account (below), so a refusal is permanent. The rule must say what happens when the existing account holds a pool or an address the arriving key or seed account cannot spend (a multi-pool viewing key from the migration, or an address added with `z_importaddress`); when two existing accounts each match part of one new account, which zcash_client_sqlite's lookup rejects as "Multiple account records matched" (`wallet.rs:2238-2242`); and when the existing account is a spending account. And what `z_getnewaccount` and `z_recoveraccounts` do next when the rule refuses the account they derive. An existing spending account for the arriving key's own change key is point 5.
4. **A refusal inside the migration.** The migration stores every key in the keystore first, then imports all accounts in one transaction, in document order (`migrate_zcashd_wallet.rs:478-538`; zcash_client_sqlite `zewif.rs:975-983`). So one refused account would drop every account and leave the keys stored, which is the state #1056 repairs (R-11). The rule must say whether a collision refuses one account or the migration, the order within one `wallet.dat` (spending keys before viewing keys), and what happens to keys already stored.
5. **A key that follows an account for its own change key.** B is A's change key, as in S-dup. In the order B, then A, A's internal key is B's external key, so the rule as written refuses A, and A's viewing key too. Then no account watches A's external addresses, and nothing removes B's account. The same holds when A is a seed account or a migrated key. An account watches the two scopes of one key (zcash_client_backend `scanning.rs:398-410`) [C], so in this order no choice watches A's external addresses, the shared scope and B's own change addresses without two accounts sharing a key:
   - refuse A: A's external addresses go unwatched in this wallet;
   - replace B's account with one for A, in one transaction (point 2): B's own change addresses go unwatched, and A's account does not spend from them (above);
   - let the two accounts share that key, as today: the owner of the shared notes varies [M R-8, W-1].
   zcashd has no such conflict: it watches only the external incoming viewing key of each Sapling key (D5) [C], so it keeps both keys and watches each key's external addresses in either order. The issue chooses one, and an import that leaves addresses unwatched says so in its answer.

**Tests:**
- P-own: for every generated key graph and import order, view-only imports and exact re-imports included, each note is listed by at most one account, and by exactly one when an account's viewing key decrypts it. When the wallet holds a key that can spend the note, the account that lists it is a spending account whose key (D1, D2) signs for it; after an upgrade, that holds for every note the view-only account listed at addresses the key watches, which is every note when the two full viewing keys are identical (R-10); the others are no longer listed, as (b)'s cost below states. Notes that no account's viewing key decrypts, such as those at A's external addresses in open point 5's order, are outside P-own: P-watch reports them. Fails today [M V-1, V-2]; after #582 alone it still fails for S-view. Under the import rule it holds only if a refused import stores nothing: in S-view's order, a stored B would be a key that can spend notes the view-only account lists.
- P-order: for a given order of imports, view-only imports included, the same account holds each note in every wallet built that way and after every rescan, and a refused import leaves no account and no key behind. Fails today: wallets built in one order credit different accounts, or a rescan moves the note [M R-8, V-1, V-2, W-1], and #582 alone leaves it failing. Under the import rule no two accounts share a 32-byte IVK, so both steps above find one account for each note. Different orders may give different owners: that is the rule's choice, where the first import wins, except that a spending key that follows a view-only account it can spend for takes that account's notes by the upgrade below. In open point 5's order, the rule as written gives A's external notes no owner.
- P-watch: for every generated key graph and sequence of steps, the funds (notes and transparent outputs) that no account lists, among those paid at or above an account's birthday to any of its addresses, external or internal, where the account is one the user asked for: a key imported with `z_importkey` or `z_importviewingkey`, a seed account made with `z_getnewaccount` or `z_recoveraccounts`, or an account of a migrated wallet. A request the rule refuses still counts, from the birthday it would have had. The birthday bound keeps the set independent of unrelated steps. `z_getnewaccount` puts the birthday at the block after the scanned tip (`get_new_account.rs:43-56`) [C], and funds paid below an account's birthday can be found by a later step that rescans below it, because the scanner tries every account's keys whatever their birthdays: Zallet's `batch_decryptor` (`sync.rs`) loads the viewing key of every account (zcash_client_sqlite `wallet.rs:2055`) [C]. They can also be found when a transaction that another account's scan found is retrieved after the account exists, since the retrieval tries every account's keys too (the enhancement step above) [C]; whether such a note is then listed is not established. So the test pays each account's funds after the step that asks for it, above that birthday. Under the rule as written the set is not empty:
  - in the order A, then B: B's own change notes;
  - in open point 5's order, B, then A, whether A is imported, migrated or a seed account: A's external notes, since A's external incoming viewing key is neither of B's [S ZIP 32], and a seed account's funds in its other pools, since a refusal creates no account. For a migrated A this holds only if open point 4 refuses one account: the migration imports every account of a `wallet.dat` in one transaction (zcash_client_sqlite `zewif.rs:975-983`) [C], so refusing the migration puts the funds of every account in that `wallet.dat` in the set. Replacing B's account with one for A leaves B's own change notes instead, and also the notes B's account found at the shared addresses unless the replacement keeps them or finds them again (open point 2). Sharing the key leaves the set empty, each account's funds counted from its own birthday, and fails P-order;
  - when open point 3's cases refuse an account, a seed account included: its funds at addresses no existing account holds, in every pool it has;
  - after an upgrade whose two full viewing keys differ: the view-only account's internal notes that the key does not watch, (b)'s cost below.

  The test asserts the whole set that the choices on open points 2 to 5 and on (b) leave; until those choices are made, it reports the set. The in-process fake chain the tests use carries Sapling notes only: it tracks no Orchard note commitment tree (`sync/repro582_chain.rs:124, 138-154` on this branch), so paying Orchard addresses needs one added, and it answers no address query (`sync/repro582_chain.rs:271-286`), so whether it shows transparent funds through full-block scanning alone is not established [C].

**A seed account's own key imported** [M R-9]:
- no new account;
- a row is stored;
- `z_exportkey` then returns the key.

**Recommendation:** K0 keeps deriving from the seed and never reads the row.

**Test:** P-k0-unchanged.

**A viewing key imported first, then its spending key** [M R-10]:
- one account, still view-only;
- `is_watch_only` true;
- -5 on send;
- the key is stored.

No call changes an account's purpose: zcash_client_backend's `WalletWrite` takes a purpose only in `import_account_ufvk`, when the account is added (`data_api.rs:4350-4355`), and no other call takes one (`:4232-5162`) [C].

**Options for #582:**
- (a) Leave it view-only, and leave the upgrade to the import rule's issue.
- (b) Spend from it anyway, so `is_watch_only` would contradict the behaviour.

**Recommendation:** (a).

**The import rule's choice: a spending key that follows a view-only account sharing a viewing key with it.** R-10 is the case where the two share the external key.
- (a) Refuse it and store nothing, as any later import.
- (b) Upgrade: the view-only account becomes a spending account for the key, or is replaced by one, in one transaction, when the key can spend every note at the view-only account's external addresses. Otherwise (a). A new seed account is treated the same way.

**Recommendation:** (b), in the plain case; how it is done is open point 2 above.
- What the key can spend: zcash_client_backend signs Sapling with the key and its internal key (`data_api/wallet.rs:3637-3645`) [C]. R-10's case, where the two share the external viewing key, meets the condition.
- The user holds the key. With (a) the wallet keeps notes it could spend as view-only, and nothing removes an account: Zallet forwards `delete_account`, but no RPC or CLI command calls it (`database/connection.rs:794-799`; `cli.rs:54-113`) [C].
- zcashd refuses a Sapling spending key only when it already holds that spending key, and its spends need only the spending key for the address. So a key imported over its watch-only viewing key becomes spendable (zcashd v6.20.0 `wallet.cpp:7456-7473, 7123`) [C].
- Today Zallet stores the key and keeps the account view-only [M R-10].
- **Cost:** with no call that changes a purpose, (b) needs either such a call upstream (a librustzcash request), or a delete and an add in one `WalletDb::transactionally`, with the rescan the add queues. AGENTS.md's four atomicity questions apply to either. Notes at the view-only account's internal addresses that the key does not watch are no longer listed; with identical full viewing keys, as in R-10, there are none.
- In S-view's order the key cannot spend the notes at the view-only account's external addresses, so (a) applies there.

## D9. After NU8

**Evidence:**
- NU8 activates at mainnet height 3,685,000 and testnet height 4,726,000 (zcash_protocol 0.12.1 `consensus.rs:384, 419`) [C].
- Sapling-to-Sapling spends stay valid [S ZIP 219].
- ZIP 318 migration needs an Ironwood internal address, which a Sapling-only account lacks [S].
- zcash_pool_migration 0.3.0 has no Sapling source [C].
- Zallet `main` has no migration RPC [C].

**Consequence:** a plain send to another account is the only way out. A send that crosses into another shielded pool needs `AllowRevealedAmounts` [C `payments.rs:680-699, 721`].

**Recommendation:** #582 makes that send possible. A guided sweep is out of scope.

**Test:** a unit test on the policy check: Sapling-only to Orchard needs `AllowRevealedAmounts`.

## D10. The UFVK passed to `verify_transactions`

**Evidence:** its rustdoc requires a UFVK "derived from the wallet seed, not read from the database" (`payments.rs:1561-1564`). The check concerns transparent outputs.

**Recommendation:** for K1–K4, derive it from the decrypted spending key, so the rule holds for every kind.

**Test:** `z_sendfromaccount` from K1 after D4.

## D11. Error codes

| Case | Today | After |
|---|---|---|
| K1–K4 send | -5, -4 or -20 [M] | success |
| Account whose row is missing | not reached | -5, with a message naming the missing key |
| Row that does not reproduce the DFVK | not reached | the keystore's existing key-mismatch error |
| Locked wallet | not reached | -13 |
| K1, K2 or K4 account pays a TEX address | `z_sendmany`: -4 "Failed to propose transaction: Change output generation failed: The account cannot receive change in the Transparent pool." [M V-3, W-2]. `z_sendfromaccount`: the same message for K1 [M W-2], and for K2 and K4 by the same path [C] | see below |
| K3 account pays a TEX address | -4 from #1021's guard, on both paths [M W-2; C] | see below |

-20 must never reach the user for any kind.

**TEX recipients.**
- Paying a TEX address from shielded funds takes two transactions, through an ephemeral transparent address that the wallet must be able to spend from again [S `zip-0320.rst:179-190`].
- zcash_client_backend refuses the ephemeral output for an account without a transparent P2PKH key (0.26.0 `fees/common.rs:911-924`; its CHANGELOG, 0.25.0) [C]. zcash/librustzcash#3157 made that refusal deliberate; the message was not discussed there [D].
- K1–K4 accounts have only a Sapling key. So once #582 lets them send, a TEX payment is the send that still fails, with a message about change. K3 stops at #1021's guard first today; once #582 lets K3 send (D2), it reaches the same message.
- `pczt_create` already refuses any TEX recipient up front, names the address, and says "Use z_sendmany instead" (`pczt_create.rs:103-116`; `zallet_core.ftl:450-452`) [C]. For these accounts that leads to the message above.
- `z_sendfromaccount` skips that check: it calls `build_pczt`, which proposes before anything looks at the recipient (`z_send_from_account.rs:97-104`; `pczt_create.rs:179-214`) [C]. A seed account gets -8 "This payment requires more than one transaction, which a PCZT cannot represent. Use z_sendmany instead." (with a newline after "cannot"), and a K1 account the message above [M W-2].

**Options:**
- (a) Leave it.
- (b) Refuse a TEX recipient from an account with no transparent key before proposing: -8, naming the address and the reason, as `pczt_create` does. One check, called by both `z_sendmany` and `z_sendfromaccount` before they propose.
- (c) Ask librustzcash for a distinct error for the ephemeral output.

**Recommendation:** (b) [C][M V-3, W-2], in #582's PR. It is one check and one message, on the paths #582 opens. (c) is optional. Test: V-3 and W-2 inverted: from K1–K4, on both paths, -8 naming the address, with no proposal made.

## D12. What the integration test asserts

#582's integration tests go in their own zcash/integration-tests PR, wired with a `ZIT-Revision` line. zcash/integration-tests#76 (open draft) asserts that a spend from an imported key fails (`assert_spend_from_imported_key_fails`); whichever of the two lands second turns that assertion into the success below.

- **A spend from an imported key succeeds:** one transaction broadcast and mined, and the destination receives the amount sent.
- **Add:**
  - a second send that spends the change note;
  - `z_sendfromaccount` from the imported account, with the PCZT half;
  - a key imported after the funds arrived, with a rescan.

## D13. Documentation and changelog

- **Book:**
  - `rpc/methods.md` (`z_importkey`): funds at the key's addresses can be spent, and change goes to the key's internal address;
  - `zcashd/rpc_status.md`: the `z_importkey` note;
  - #1003's `ismine` caveat, only if it exists by then. #1003, an open issue, asks for it in the three places that describe `ismine` in `z_validateaddress`. That method comes with #986, which is open, and its `ismine` report with #993, which was merged into #986's branch rather than `main`. At 85782e5 neither the method nor any `ismine` text is on `main` [C]. If #986 and the caveat reach `main` before #582's PR, the PR removes the caveat from those three places; otherwise there is nothing to remove.
- **Root `CHANGELOG.md`:**
  - "Fixed": sends from imported Sapling keys and migrated Sapling-only accounts;
  - "Changed": the change policy, if D6 lands;
  - "Changed": `z_sendmany` and `z_sendfromaccount` refuse a TEX recipient from an account with no transparent key with -8, if D11 (b) lands.
- **Nothing** for `zallet-core/CHANGELOG.md` or the backend changelog.

## D14. Related, filed separately

`z_exportviewingkey` refuses the address of a key imported with `z_importkey` and calls the account view-only [M R-7].

## Reviewer themes, applied

| Theme | Where it is handled |
|---|---|
| Write atomicity | D1–D4 add no writes, only reads. The writes a later step needs are outside #582: the import rule's refusal stores nothing, and its upgrade (D8) is an upstream call or a delete and an add in one transaction. The repair path, which does write, has its own issue, #1056. |
| Stale snapshots | D1 and D3: the DFVK used for the lookup is read with the account under one wallet handle. The decrypted key must reproduce that same DFVK, or it is refused. D4: the signer looks the key up when it signs, not when the PCZT was made. |
| Edge populations of accounts | D2: no mnemonic, one seed or two seeds; a wallet holding only imported keys; K3 and K4 alongside seed accounts. |
| Cross-account conflicts | D1: an exact lookup by viewing key. D8: a key and its change key, a seed account's change key, and a view-only key over a spending key, all measured; one import rule for them, kept out of #582's scope, where the first import wins and a spending key upgrades a view-only account it can spend for; its design issue's open points are listed in D8. D4: a PCZT names each spend's key one way only. |
| Docs drift | D13: the book's places, #1003's caveat if it has landed, and the changelog. |
| Error codes | D11: no -20 for any kind, and zcashd's -5 and -13 kept. |
| Minimal API surface | One crate-private keystore method and one proprietary PCZT field. No new RPC, option or config key. |
| What belongs in librustzcash | Nothing for D1–D3. D4 option (b) could correct the PCZT path upstream instead. D5 option (b), D8's upgrade if done as a call that changes a purpose, and D11 option (c) would need upstream changes. #964's per-spend proof key choice can be made in Zallet (D4, options for proving), so it needs nothing upstream. |

## Appendix A. Reproduction tests

All run in process against a fake testnet chain built from height 2,000,000. Funding is real Sapling notes in real note commitment trees, and broadcasts are recorded. There is no network.

The tests are on this branch, R-0 to R-14 in `zallet-core/src/components/json_rpc/methods/repro582.rs` and the others in `verify582.rs` beside it, and `cargo test -p zallet-core --features zcashd-import,rpc-cli,tokio-console --lib 582 -- --nocapture --test-threads=1` runs them.

| Test | What it does | Result at 85782e5 |
|---|---|---|
| R-0 | seed account, `z_sendmany` | success, 1 broadcast |
| R-1 | `z_importkey`, `z_sendmany` | -5 "Invalid from address, no payment source found for address." |
| R-2 | `z_importkey`, `z_sendfromaccount` | -5 "Account has no payment source." |
| R-3 | `z_importkey`, `pczt_create`, `pczt_sign` | no signing hints; 0 of 1 spends signed; 5 Sapling outputs; fee 25,000 zat |
| R-4 | seed account, `pczt_create`, `pczt_prove` | -25 "Failed to create Sapling proofs: Prover(MissingProofGenerationKey)" |
| R-5 | K4 built as the migration builds it, `z_sendmany` | -20 "Error: Query returned no rows" plus the feedback banner |
| R-6 | K3, `z_sendmany` | -4, #1021's guard |
| R-7 | `z_importkey`, `z_exportkey` and `z_exportviewingkey` | the key; -4 "Cannot export viewing key for an imported view-only account" |
| R-8 | a key and its change key both imported, 27 wallets in four sets (1, 6, 10 and 10) | 2 accounts; the note listed once; the owner varies (A 10, B 17); in the 20 wallets where the owner was recorded after each import, the second import moved the note away from the first account in 11 |
| R-9 | a seed account's own key imported | 1 account; row stored; `z_exportkey` -5 before, the key after |
| R-10 | viewing key, then spending key | 1 account; `is_watch_only` true; -5 on send |
| R-11 | a key stored with no account, funded | nothing listed; balance 0; -5 on send; `z_exportkey` returns the key |
| R-12 | K2 built as the migration builds it (no derivation), `z_sendmany`, `z_sendfromaccount` | -5 "Invalid from address, no payment source found for address."; -5 "Account has no payment source." |
| R-13 | K3, `pczt_create` and `z_sendfromaccount`; then `create_pczt_from_proposal` called directly | -4 from #1021's guard, twice; the direct PCZT's spend path is m/32'/1'/0x7FFFFFFF' under the mnemonic, the parent key's path |
| R-14 | K4 as in R-5, `pczt_create`, `pczt_sign`, `z_sendfromaccount` | hints name the legacy seed and index 3; spend path m/32'/1'/3' under the legacy seed; 0 of 1 spends signed; -20 "Error: Query returned no rows" |
| V-1 | A's viewing key and B = A's internal key imported, B's address funded, three sets of 8 wallets | view-only A credited in 17 of 24 (6, 6 and 5 of 8); B: -4 "Insufficient balance" where A is credited, -5 where B is |
| V-2 | a seed account's Sapling change key imported with a rescan, three sets of 8 wallets | the change note moved to the new account in 11 of 24 (4, 3 and 4 of 8) |
| V-3 | `z_importkey`, `z_sendmany` to a TEX address | -4 "Failed to propose transaction: Change output generation failed: The account cannot receive change in the Transparent pool." |
| W-1 | a key A, then its internal key B, imported in that order, 6 wallets; then two rescans started by unrelated imports | owner after B's import: A in 3, B in 3; a later rescan moved it in 5 of 6 |
| W-2 | a TEX payment from each kind: K0 and K1 with `z_sendfromaccount`, K2, K3 and K4 with `z_sendmany` | K0: -8 "This payment requires more than one transaction, which a PCZT cannot represent. Use z_sendmany instead." (with a newline after "cannot"); K1, K2, K4: -4, the change message above; K3: -4, #1021's guard |

# Security findings — `bitvmx-protocol-builder`

> **Handling.** This report and the PoC suite in `tests/security_poc/` describe working
> misbehaviours of the signing core. Keep both out of any public branch until the fixes land.

---

## 1. Scope

| Item | Value |
|---|---|
| Crate | `bitvmx-protocol-builder` 0.8.11 (lib `protocol_builder` + bin `protocol_builder`) |
| Commit | `74a3dc3` (`dev`) |
| Build | Every BitVMX repository at its `dev` head, linked through the workspace `paths` overrides |
| Date | 2026-12-04 |

**Security assumption.** L2 is trusted. In `rust-bitvmx-client`, L2 authenticates to the broker as
`components.l2`, and a request from L2 is assumed to be correct. The "Impact on bitvmx-client" notes
follow that assumption; "client SEC-NN" refers to `rust-bitvmx-client/SECURITY_FINDINGS.md`. Client
file references are relative to `rust-bitvmx-client/src/program/protocols/`; paths that start with `src/` are
relative to `rust-bitvmx-client/`.

**Severity rubric.**
- **Attacker** means a protocol counterparty or a network party. **Caller** means trusted protocol code or local config.
- **Fail-open** means the builder produces a *valid* signature for something the caller did not ask for or intend. **Fail-safe** means the builder produces invalid or unspendable artifacts.
- **Medium**: a silent fail-open in the signing core triggered by a natural caller input, or a broken advertised feature under normal use.
- **Low**: fail-safe and needing a caller mistake, or needing a strong local precondition.
- **Info**: no security impact, or not reachable by any realistic caller.

---

## 2. Summary

| ID | Severity | Title |
|---|---|---|
| SEC-01 | Medium | `sign()` signs stale cached sighashes after the graph changes |
| SEC-02 | Medium | `InputSpec::Index` connections keep a stale vout; duplicate outpoints accepted |
| SEC-03 | Medium | P2WSH ECDSA sighash commits to the scriptPubKey instead of the witness script |
| SEC-04 | Medium | `SpendMode::Scripts{leaves: []}` pre-signs every leaf; out-of-range leaf index panics |
| SEC-05 | Low | `key_path_sign: SignMode::Skip` is ignored for the Taproot key path |
| SEC-06 | Low | `sign()` signs whatever digest is stored: write access to storage yields signatures |
| SEC-07 | Low | Deserialized `Protocol` is not validated, so a tampered or corrupt record causes panics |
| SEC-08 | Low | Two `Recover` outputs in one transaction get HashMap-order-dependent amounts |
| SEC-09 | Low | CSV leaf requirement and input nSequence are never cross-checked |
| SEC-10 | Low | `verify_winternitz_signatures_aux(keep_message=true, None)` builds an unspendable leaf |
| SEC-11 | Low | External node txid ignored for `txid: None` connections, so children spend `0000…:n` |
| SEC-12 | Low | No implicit-fee bound, no `MAX_MONEY` check, unchecked u64 sums |
| SEC-13 | Low | `add_connection` is not atomic and leaves an output plus a dangling edge on error |
| SEC-14 | Low | `':'` in a transaction name panics, or misroutes output amounts, in `compute_minimum_output_values` |
| SEC-15 | Info | Test helpers with a fixed mnemonic and password ship in the production library |
| SEC-16 | Info | Studio YAML export path traversal via protocol name |
| SEC-17 | Info | CPFP speedup credits no change for speedup inputs, so their whole value becomes fee |
| SEC-18 | Info | Index getters panic on out-of-range indices |
| SEC-19 | Info | `scripts::kickoff` lacks the trailing `OP_PUSHNUM_1` of its sibling templates |
| SEC-20 | Info | `stage_from_3_and_upward` overwrites bob's selection key metadata |

Totals: Critical 0, High 0, Medium 4, Low 10, Info 6.

---

## 3. Findings

### SEC-01: `sign()` signs stale cached sighashes after the graph changes

| | |
|---|---|
| Severity | Medium |
| Status | CONFIRMED |
| Location | `builder/protocol.rs:281-288` (`sign()` only calls `compute_signatures`); `builder/protocol.rs:764-805` (`compute_signatures` signs `input.hashed_messages()` exactly as cached by `build()`); `errors.rs:225` (`ProtocolNotBuilt`, defined but never used). For MuSig2, key-manager signs the message stored at `generate_nonce` time (key-manager `src/musig2/musig.rs:774`). |

**Description.** There is no build state and no graph fingerprint, and `sign()` never recomputes sighashes. Any mutation after `build()` and before `sign()` produces signatures over sighashes that no longer match the transactions. Examples are `compute_minimum_output_values()`, adding a connection, `update_transaction`, or reloading and editing. MuSig2 nonces were also generated for the old messages.

**Impact.** There are two outcomes, depending on what the mutation changed. The second is a fail-open:
- If the mutation changes a parent txid, the pre-signed transaction is silently invalid, which locks funds in the affected branch.
- If the parent has a fixed txid (an external funding UTXO) and the mutation changes only the child's outputs, the stale signature is **valid** for the pre-mutation transaction. With the client's `Recover` pattern, that version keeps the 540-sat placeholder, so it pays ≈99.5% of the input as fee. For Aggregate inputs, every co-signer holds the aggregate.

The same root cause makes `sign()` a blind signing oracle for anyone who can write the stored record (SEC-06).

**Reachability.** The client calls `compute_minimum_output_values()` before `build()` (`gc_drp.rs:438-439`, `dispute/mod.rs:959-960`, `union/dispute_core.rs:530-533`). It signs much later, after reloading from storage (`protocol_handler.rs:197`, called from `src/program/program.rs:446`). No current client path mutates between the two calls, so this is not reachable today: the intended order is right but not enforced.

**Attack scenario.** An integrator calls `compute_minimum_output_values()` after `build()` instead of before it. `sign()` succeeds without complaint. The input is funded by an external UTXO and the transaction has a `Recover` output. A co-signer (or anyone who obtains the stored signature) broadcasts the pre-mutation version, which the signature validly authorizes. 99,460 of 100,000 sat go to miners instead of the intended recipient.

**PoC.** `tests/security_poc/poc_sec_01_stale_sighash_signed.rs`: `poc_sec_01_stale_sighash_after_mutation`, `poc_sec_01_stale_signature_valid_for_pre_mutation_tx`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_01_
```
Result (both FAIL, i.e. reproduce):
```
compute_minimum_output_values -> Ok(()); sign -> Ok(())
start output value now 5128 sat; child spends b0146a21…0ee8:0 ; start txid now 3421a58d…db24
signed msg  ce50e964abc16ba735d3ab94103fa64c870a31c8205a2477c6de1eb7fa802555
current msg bbd677b75af2bfa8f7012c1eb6c85449757d1ed33718336ea7000ae65f37379f
assertion `left == right` failed: signature covers a stale sighash
test …::poc_sec_01_stale_sighash_after_mutation ... FAILED

both versions spend 2222…2222:0; input 100000 sat
pre-mutation  tx 6a041b4f…d0b0: outputs 540 sat, fee 99460 sat, signature valid = true
current       tx a6f740d9…a9b1: outputs 99885 sat, fee 115 sat, signature valid = false
test …::poc_sec_01_stale_signature_valid_for_pre_mutation_tx ... FAILED
```

**Impact on bitvmx-client.** The client does not mutate a protocol between `build` and `sign`.

**Fix.** Recompute each sighash inside `sign()` from the current graph and refuse to sign on mismatch (return `ProtocolNotBuilt`, or a new `StaleBuild`). For MuSig2, also compare against the message key-manager stored at nonce generation. Make all mutators clear the cached messages and signatures. A weaker alternative is to store a digest of `(sorted txids, prevouts, spend modes)` at the end of `build()` and check it in `sign()`. The recompute-in-`sign()` change also resolves SEC-06.

---

### SEC-02: `InputSpec::Index` connections keep a stale vout; duplicate outpoints accepted

| | |
|---|---|
| Severity | Medium |
| Status | CONFIRMED |
| Location | `builder/protocol.rs:235-245` (the `InputSpec::Index` branch only bounds-checks); `builder/protocol.rs:697-701` (`update_transaction_ids` patches only `previous_output.txid`); `graph/graph.rs:330-335` (`get_prevouts` takes the sighash prevout from the **edge**); `graph/graph.rs:200-221` (`connect` has no one-edge-per-input or unique-outpoint check). |

**Description.** `Protocol::add_transaction_input(prev_txid, previous_output, …)` and `ProtocolBuilder::add_timelock_input` fix `vout` when the input is created. Connecting that input to a different output later (`OutputSpec::Index(n)`, `InputSpec::Index(i)`) wires the graph, and the signed prevouts, to output `n` while the transaction still spends the old `vout`. The two views disagree silently.

Two more inconsistent states share the root cause:
- Connecting the same output twice into the same transaction yields a signed, consensus-invalid transaction (`bad-txns-inputs-duplicate`).
- With two edges into one input, the outpoint txid comes from the parent processed last in `update_transaction_ids`, while prevouts and `output_type` (keys and leaves) come from whichever edge `get_prevouts`/`connect` saw last.

**Impact.** The graph's model of which pre-signed transaction spends which connector is wrong, and the resulting signatures can be **valid**. BIP341 commits to the outpoints as listed in the transaction, plus the amount and scriptPubKey of each *spent* output. Whenever the stale and intended outputs are identical, the builder's digest equals the validator's:
- P2WPKH/P2WSH with equal amount and script: the signature is valid for the wrong outpoint.
- Taproot with identical connector outputs (same key, leaves and value): likewise valid. Identical outputs are realistic: `ClaimGate` stop outputs are identical whenever no subset covenant is given (`ClaimGate::new` in the client's `claim.rs`). When the outputs differ, the Taproot signature is invalid and that branch is locked.

The result is two *valid* pre-signed transactions racing for one connector, while the intended connector is never spent. The protocol's branch exclusivity silently breaks.

**Reachability.** A counterparty cannot reach this, because indices come from protocol code. The client keeps them consistent by hand: `claim.rs:292-314` passes the same `self.vout + 1` to `add_transaction_input` and to the `OutputSpec`. A latent duplicate-input instance exists in the client (see below). One plausible author slip is enough to trigger it: a placeholder vout followed by `Index` wiring, which `add_timelock_input` (`builder.rs:106-129`) invites.

**Attack scenario.** A protocol author declares `child`'s input with a placeholder vout 0 and then wires it to connector `parent:1` with `InputSpec::Index`. Another transaction, `other`, legitimately spends `parent:0`. Both are pre-signed, and both signatures are valid for `parent:0`. A counterparty who prefers `child`'s branch broadcasts it first and consumes `parent:0`, so `other`'s branch can never confirm. `parent:1` is never spent.

**PoC.** `tests/security_poc/poc_sec_02_index_input_stale_vout.rs`: `poc_sec_02_p2wpkh_signature_valid_for_wrong_outpoint`, `poc_sec_02_taproot_signature_valid_for_wrong_outpoint`, `poc_sec_02_duplicate_outpoint_in_one_tx`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_02_
```
Result (all three FAIL, i.e. reproduce):
```
child spends 7ef0e9c9…6286:0 (graph says 7ef0e9c9…6286:1); signature valid on-chain: true
other spends 7ef0e9c9…6286:0; signature valid on-chain: true
test …::poc_sec_02_p2wpkh_signature_valid_for_wrong_outpoint ... FAILED

child (graph: parent:1) spends 3f4b3e2a…3591:0: success=true error=None opcode=None final_stack_len=1
other (graph: parent:0) spends 3f4b3e2a…3591:0: success=true error=None opcode=None final_stack_len=1
test …::poc_sec_02_taproot_signature_valid_for_wrong_outpoint ... FAILED

build_and_sign -> Ok(()); child inputs: [OutPoint { txid: 78936a8b…e2f6, vout: 0 }, OutPoint { txid: 78936a8b…e2f6, vout: 0 }]
test …::poc_sec_02_duplicate_outpoint_in_one_tx ... FAILED
```

**Impact on bitvmx-client.** Latent instance in `claim.rs:287-317` (`add_claimer_win_connection`): each iteration of `for i in 0..self.stop_count` adds an input spending `(self.from, self.vout + 1)`, while the stops live at `vout + 1 + i`. With `stop_count > 1` the transaction has duplicate inputs and the builder signs it. Every current caller (`dispute/mod.rs:957`, `gc_drp.rs:436-437`, `protocol_handler.rs:896, 930`) passes a gate with one stopper; the multi-stopper gate in `cardinal/slot.rs` indexes its stops correctly (`slot.rs:707`) and never calls it.

**Fix.**
- In `add_connection_aux`, after resolving `output_index`, always set `to_tx.input[input_index].previous_output.vout = output_index`. If the existing value differs and is not a placeholder, return an error.
- In `update_transaction_ids`, set both txid and vout from the edge.
- In `connect`, reject a second edge into the same `(to, input_index)`. This also removes the two-edges-into-one-input state.
- In `build`, reject any transaction whose inputs contain duplicate `previous_output`.
- Add a regression test that executes both conflicting spends.

---

### SEC-03: P2WSH ECDSA sighash commits to the scriptPubKey instead of the witness script

| | |
|---|---|
| Severity | Medium |
| Status | CONFIRMED |
| Location | `types/output.rs:713-732` (`ecdsa_script_sighash`). Reached from `compute_ecdsa_sighash` (`output.rs:444-450`), and through that from `build()`/`build_and_sign()` (`protocol.rs:744-750`) and `sign_ecdsa_input` (`protocol.rs:325-331`). |

**Description.** The function builds `script_pubkey = ScriptBuf::new_p2wsh(&WScriptHash::from(script))` and passes it to `SighashCache::p2wsh_signature_hash(input_index, witness_script, value, ty)`. In rust-bitcoin 0.32.102 the second parameter is the **witness script**, used verbatim as the BIP143 scriptCode (`bitcoin-0.32.102/src/crypto/sighash.rs:861-876`). Compare `p2wpkh_signature_hash` at `:840-847`, which takes the scriptPubKey and derives the code. The digest therefore commits to scriptCode `0x22 0x00 0x20 <sha256(ws)>`, not to the witness script. The builder never verifies ECDSA signatures after signing (it does verify Schnorr), so nothing catches it. The existing suite builds P2WSH outputs (`builder_connection_test.rs`, `builder_outputs_test.rs`) but never executes a spend.

**Impact.** Every ECDSA signature the builder produces for a `SegwitScript` (P2WSH) input fails consensus. Any value in a builder-made P2WSH output whose spend relies on the pre-signed transaction is stuck until every script signer re-signs with fixed code. For multi-party scripts that needs the counterparty's cooperation. The outcome is fail-safe: no witness script makes this digest valid elsewhere.

**Reachability.** P2WSH is an advertised feature (`README.md:12`), and the CLI's `connect-with-external-transaction` builds a P2WSH output (`cli.rs:297-311`). Public entry points include `OutputType::segwit_script`, `ProtocolBuilder::add_p2wsh_output` / `add_p2wsh_connection` and `Protocol::sign_ecdsa_input`. bitvmx-client has no P2WSH usage, so the client is not affected today.

**Attack scenario.** No attacker is needed to cause the failure. A protocol funds a P2WSH connector and pre-signs its spend as a fallback path. The fallback is invalid, and a counterparty can exploit that by stalling: the honest party cannot enforce the fallback without the counterparty re-signing.

**PoC.** `tests/security_poc/poc_sec_03_p2wsh_sighash_wrong_script_code.rs`: `poc_sec_03_builder_signed_p2wsh_spend_is_invalid`, plus the control `poc_sec_03_correct_bip143_sighash_spends_control`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_03_
```
Result (PoC FAILS, i.e. reproduces; control passes):
```
cached msg == sighash(scriptCode = scriptPubKey): true
signature valid over BIP143 sighash(scriptCode = witnessScript): false
P2WSH spend executed with SegwitV0 rules: success=false error=None opcode=None final_stack_len=1
test …::poc_sec_03_builder_signed_p2wsh_spend_is_invalid ... FAILED

control (signature over witnessScript-based BIP143 sighash): success=true error=None opcode=None final_stack_len=1
test …::poc_sec_03_correct_bip143_sighash_spends_control ... ok
```

**Impact on bitvmx-client.** The client builds no P2WSH outputs.

**Fix.** Pass `script.get_script()` to `p2wsh_signature_hash`. Add a SegwitV0 execution test like the control above, and verify ECDSA signatures after signing, as the code already does for Schnorr.

---

### SEC-04: `SpendMode::Scripts{leaves: []}` pre-signs every leaf; out-of-range leaf index panics

| | |
|---|---|
| Severity | Medium |
| Status | CONFIRMED |
| Location | `types/output.rs:977-980` (`Scripts{leaves}` goes to `select_leaves`); `types/output.rs:992-1005` (`select_leaves`: an empty list returns every leaf, and `leaves[leaf_index]` panics at `:1003` on a bad index); `graph/estimate.rs:88-91` (the same panic; also, `Scripts{[]}` estimates only the key-path size, so the fee estimate is low). |

**Description.** `SpendMode::Scripts { leaves }` is documented as "the specified script paths", but an empty list is treated as `ScriptsOnly`. Any caller that computes the list dynamically and gets an empty result therefore pre-signs every leaf of the output, failing open. An out-of-range index in `Script{leaf}` or `Scripts{leaves}` aborts the process instead of returning an error.

**Impact.** The over-signed leaf lets the *same* child transaction confirm through a leaf the caller did not intend. Each extra signature is a `SIGHASH_ALL` signature over that child, so it cannot authorize a modified transaction or redirect value. The real impact is bypassing an intended leaf's timelock, preimage or WOTS-commitment conditions. BitVMX's game logic depends on which leaf commits which data, so this matters. With `SignMode::Aggregate`, every co-signer holds those signatures. Tests cannot detect the problem, because extra signatures break nothing.

**Reachability.** The client's `protocol_handler.rs:988` builds `SpendMode::Scripts { leaves }` from `DisputeConfiguration.{prover,verifier}_actions` (`dispute/config.rs:24-26`). That config is deserialized from `globals` (`dispute/config.rs:69`) and set through the local API's `SetVar` (`dispute/config.rs:74`). This is local application input, not peer input. An empty `Vec` is a natural way for an integrator to write "nothing special".

**Attack scenario.** An integrator configures an empty actions list, intending that only the timelocked leaf be usable. The builder pre-signs every leaf of the output. A co-signer holding the aggregate signature confirms the child immediately through the non-timelocked leaf, skipping the CSV delay (or the preimage or commitment) that the protocol relied on.

**PoC.** `tests/security_poc/poc_sec_04_leaf_selection.rs`: `poc_sec_04_empty_scripts_list_signs_all_leaves`, `poc_sec_04_out_of_range_leaf_panics`, plus the impact bounds `poc_sec_04_unintended_leaf_spends_child_control` and `poc_sec_04_unintended_leaf_signature_bound_to_child_control`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_04_
```
Result (both PoCs FAIL, i.e. reproduce; both bounds pass):
```
Scripts{leaves: []} -> leaf0 signed: true, leaf1 signed: true
test …::poc_sec_04_empty_scripts_list_signs_all_leaves ... FAILED

thread … panicked at src/types/output.rs:1003:41:
index out of bounds: the len is 2 but the index is 5
build_and_sign with leaf=5 of 2 panicked: true
test …::poc_sec_04_out_of_range_leaf_panics ... FAILED

child via unintended leaf 0: success=true error=None opcode=None final_stack_len=1
test …::poc_sec_04_unintended_leaf_spends_child_control ... ok

same signature on a modified child: success=false error=Some(SchnorrSig) opcode=Some(OP_CHECKSIG) final_stack_len=2
test …::poc_sec_04_unintended_leaf_signature_bound_to_child_control ... ok
```

**Impact on bitvmx-client.** The leaf lists come from `DisputeConfiguration`, which L2 sets through `SetVar`. L2 is trusted, so this is not an attack path in the client.

**Fix.** Make `select_leaves` return `Result`. Treat `Scripts{leaves: []}` as an error, or as "no leaves". Validate every index `< leaves.len()` with `ProtocolBuilderError::MissingTaprootLeaf`, both in `spend_mode_params` and in `estimate_input_witness_bytes`, and make the `estimate.rs` leaf selection match what is signed. Better still, validate the `SpendMode` against the output in `InputType::set_output_type` at connect time.

---

### SEC-05: `key_path_sign: SignMode::Skip` is ignored for the Taproot key path

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `types/output.rs:851-900`. `taproot_key_only_signature` branches only on `SignMode::Aggregate`; every other mode, `Skip` included, calls `sign_schnorr_message_with_tap_tweak(internal_key)`. Script leaves do honour `Skip` (`output.rs:810-812`). |

**Description.** Leaf signing and key-path signing interpret `SignMode::Skip` differently. For the key path, `Skip` behaves like `Single`.

**Impact.** The outcome depends on whose internal key it is:
- **Owned by this node's KeyManager:** the key path is signed although the caller asked to skip it. That is a valid signature that confirms the child through the key path, bypassing every leaf condition. It is fail-open, but it only helps someone who obtains the stored signature.
- **Not owned** (a co-signer's key, a MuSig2 aggregate, or a NUMS key): `sign()`/`build_and_sign()` fails with `KeyPairNotFound` for the whole protocol. So `All{Skip}`/`KeyOnly{Skip}` is unusable with exactly the keys where `Skip` makes sense.

**Reachability.** The client never uses `key_path_sign: SignMode::Skip` (only `Single` and `Aggregate`), so this is latent.

**Attack scenario.** A protocol uses `SpendMode::All { key_path_sign: Skip }` on an output whose internal key belongs to this node, intending that the child be spendable only through its leaves. The builder stores a valid key-path signature anyway. Anyone who obtains the stored signature can confirm the child through the key path, without satisfying any leaf's timelock or commitment.

**PoC.** `tests/security_poc/poc_sec_05_keypath_skip_ignored.rs`: `poc_sec_05_all_skip_still_signs_key_path`, plus `poc_sec_05_keyonly_skip_with_foreign_key_errors_control` (documents the fail-closed variant).
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_05_
```
Result (PoC FAILS, i.e. reproduces; control passes):
```
leaf with SignMode::Skip signed: false | key path with key_path_sign: Skip signed: true (valid for child: Some(true))
test …::poc_sec_05_all_skip_still_signs_key_path ... FAILED

KeyOnly{Skip} with an internal key the KeyManager does not hold -> Err(SignatureError(KeyPairNotFound("sign_schnorr_message_with_tap_tweak …")))
test …::poc_sec_05_keyonly_skip_with_foreign_key_errors_control ... ok
```

**Fix.** Return `Ok(None)` for `Skip` in `taproot_key_only_signature`, and skip the key-path sighash, mirroring the leaf behaviour.

---

### SEC-06: `sign()` signs whatever digest is stored: write access to storage yields signatures

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `builder/protocol.rs:764-805` (`compute_signatures` signs `input.hashed_messages()`); `types/input.rs:345-358` (those messages come from the stored record); `builder/protocol.rs:56-58` (`load` trusts that record). The keys used also come from the stored `OutputType`. |

**Description.** This is the combination of SEC-07 (stored `Protocol` trusted on load) and SEC-01 (`sign()` signs cached digests without recomputing them). Whoever can write the stored protocol record between `build()` and `sign()` chooses what the node's keys sign.

**Impact.** Write access to the protocol store turns into valid signatures from the keystore over arbitrary transactions. The sample client config keeps protocols in an **unencrypted** `storage.db` while the keystore is password-encrypted (`rust-bitvmx-client/config/op_1.yaml:14-19`).

**Severity rationale.** Low. A local-disk-write precondition usually implies access to the keystore password, which sits in the same config file.

**Attack scenario.**
1. The victim's node runs `build()`, which persists the protocol.
2. During the setup window (the MuSig2 nonce exchange), an attacker with write access to the protocol store replaces the cached digest of the victim's ECDSA or Schnorr single-sig input with the sighash of a theft transaction.
3. The node runs `sign()` (`src/program/program.rs:446`) and saves the signature, which the attacker reads back and uses to broadcast the theft transaction.

**PoC.** `tests/security_poc/poc_sec_06_sign_signs_stored_digest.rs`: `poc_sec_06_tampered_cached_sighash_signed_blindly`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_06_
```
Result (FAILS, i.e. reproduces):
```
victim signature over attacker theft tx 743097a2…a9f2 (99_000 sat to attacker): valid = true
test …::poc_sec_06_tampered_cached_sighash_signed_blindly ... FAILED
```

**Impact on bitvmx-client.** The client keeps protocol records in an unencrypted `storage.db`, so exploiting this needs write access to that file.

**Fix.** Same as SEC-01: recompute sighashes inside `sign()` from the current graph. Separately, authenticate stored records (storage-backend SEC-07).

---

### SEC-07: Deserialized `Protocol` is not validated, so a tampered or corrupt record causes panics

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `builder/protocol.rs:56-58` (`load`) uses the derived `Deserialize` for the petgraph graph, `node_indexes`, `Connection` indices, `hashed_messages` and `OutputType`. Panic sinks include `graph/graph.rs:333-334, 364, 995` and `types/input.rs:353` (`expect("Invalid message size")`). |

**Description.** No structural validation runs on load. `OutputType::script_pubkey` is trusted rather than recomputed from `(internal_key, leaves)`.

**Impact.** A corrupt or tampered storage record crashes the node instead of producing an error. A record whose `script_pubkey` does not match its leaves or keys yields signatures and witnesses for a different output than the transaction pays to. The unvalidated record also enables SEC-06, where a storage writer chooses what `sign()` signs. Integrity of the store is storage-backend's job (storage-backend SEC-07).

**Attack scenario.** A party able to modify the node's protocol store (or a disk corruption) changes one edge's `output_index` to an out-of-range value. On the next `build()` the node panics. In bitvmx-client the main loop turns a panic into a coordinated shutdown, so the node stops participating in the protocol.

**PoC.** `tests/security_poc/poc_sec_07_untrusted_deserialization.rs`: `poc_sec_07_tampered_record_panics_on_build` round-trips through `serde_yaml`, sets one `output_index` to 7, then calls `build()`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_07_
```
Result (FAILS, i.e. reproduces):
```
thread … panicked at src/graph/graph.rs:334:33:
index out of bounds: the len is 1 but the index is 7
build() on tampered protocol panicked: true (result: None)
test …::poc_sec_07_tampered_record_panics_on_build ... FAILED
```

**Fix.** Add `Protocol::validate()` and call it from `load()`. It should check that `node_indexes` is a bijection onto the graph's nodes, that every edge's `output_index` and `input_index` are within bounds of both the transaction and the `outputs`/`inputs` vectors, that each `inputs.len() == transaction.input.len()`, that message lengths are 32, and that `script_pubkey == f(internal_key, leaves)` (or recompute it). Replace the indexing above with `.get()`.

---

### SEC-08: Two `Recover` outputs in one transaction get HashMap-order-dependent amounts

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `graph/graph.rs:530` declares `recover_outputs: HashMap<String, NodeIndex>`. The loop at `graph/graph.rs:550-606` computes each recover value as parents − all other outputs − fee, and reads the other recover output's *current* value (`:573-579`). |

**Description.** The first recover output visited takes the surplus; the second keeps the 540-sat placeholder. `std` HashMaps are randomly seeded per instance and per process. The README promises that `RECOVER_AMOUNT` "scoop[s] up any leftover value". SEC-14's HashMap-order issue is the same class of bug.

**Impact.** Two honest participants building the same definition can get different amounts and txids. Their MuSig2 messages then never match, so setup fails, or the parties hold divergent views of the protocol.

**Reachability.** The client adds one `Recover` per transaction (`protocol_handler.rs:903, 942`, and the dispute and dispute-core protocols), so this is latent.

**Attack scenario.** No attacker is needed. A protocol definition with two `Recover` outputs on one transaction is built independently by two operators. Each derives a different txid for that transaction and every descendant, so the MuSig2 signing round for the protocol cannot complete and setup stalls.

**PoC.** `tests/security_poc/poc_sec_08_multiple_recover_outputs.rs`: `poc_sec_08_two_recover_outputs_order_dependent` (32 identical builds).
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_08_
```
Result (FAILS, i.e. reproduces). The split between the two txids is random and changes from run to run:
```
txid 05475028…95f9: out0=99312 out1=540 (seen 22/32)
txid e7cab8e3…7533: out0=540 out1=99312 (seen 10/32)
assertion `left == right` failed: identical protocol definitions produced different transactions
  left: 2
 right: 1
test …::poc_sec_08_two_recover_outputs_order_dependent ... FAILED
```

**Fix.** Reject more than one `Recover` output per transaction, or split deterministically (by output index). Iterate in a deterministic order (`BTreeMap`, or topological order).

---

### SEC-09: CSV leaf requirement and input nSequence are never cross-checked

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `types/connection.rs:128-139` sets nSequence only from the connection's `timelock` (default `Sequence::ENABLE_RBF_NO_LOCKTIME` = `0xFFFFFFFD`, disable flag set). `scripts.rs:529-544` (`timelock`) and `:496-527` emit `<n> OP_CSV`. `builder/builder.rs:446-457` (`add_linked_message_connection`) hard-codes `timelock = 0` for the timelock output. |

**Description.** A leaf's CSV requirement and the spending input's nSequence are set independently, and nothing checks them against each other. The builder signs `SIGHASH_ALL`, which commits to nSequence. If the pre-signed spend is invalid, the fix needs a new signing round with every co-signer (MuSig2).

**Impact.** It is fail-safe: the builder never authorizes anything extra, but one pre-signed path becomes unusable. A timeout or punishment path that a party depends on can be pre-signed as permanently invalid. If the counterparty refuses to re-sign, the party cannot enforce that branch and the funds are locked or lost. `add_linked_message_connection` sets nSequence 0 on the timelock input, so a `to` transaction that spends via the expired (CSV) leaf can never be valid.

**Reachability.** It needs the author to pair the *intended* leaf with a missing or too-low timelock. Every client timeout path pairs them correctly:
- `protocol_handler.rs:840`/`877`: `timelock(2*N)` with `Some(2*N)`.
- `claim.rs:179`: leaf 1 is `timelock(N)`, with `Some(N)`.
- `union/accept_pegin.rs`: `Some(long_timelock)`.

`add_linked_message_connection` and `add_timelock_connection` have no client callers.

**Not every unsatisfiable pre-signed CSV leaf is a bug.** `SpendMode::All` routinely pre-signs CSV leaves the child is not meant to use. The client's stopper transactions do this in `claim.rs`: `CANCEL_CLAIM` signs `SpendMode::All` over `[check_aggregated_signature, timelock(N)]` (built at `claim.rs:179`) with `timelock: None`. A fix must not reject that pattern.

**Attack scenario.** A protocol author wires a punishment transaction to spend a `timelock(N)` leaf with `SpendMode::Script{leaf}` but forgets the connection timelock. The builder pre-signs it with nSequence `0xFFFFFFFD`, so `OP_CSV` always fails. When the punishment is needed, the honest party cannot broadcast a valid transaction, and the cheating counterparty refuses to re-sign.

**PoC.** `tests/security_poc/poc_sec_09_csv_sequence_mismatch.rs`: `poc_sec_09_csv_leaf_presigned_with_unsatisfiable_sequence`. Controls: `poc_sec_09_plain_checksig_leaf_spendable_control` (harness positive control), and `poc_sec_09_all_mode_noncsv_leaf_spend_succeeds_control` / `poc_sec_09_all_mode_csv_leaf_presigned_unsatisfiable_control`, which reproduce the legitimate `ClaimGate` `SpendMode::All` shape.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_09_
```
Result (PoC FAILS, i.e. reproduces; all three controls pass):
```
control (no CSV): success=true error=None opcode=None final_stack_len=1
test …::poc_sec_09_plain_checksig_leaf_spendable_control ... ok

input nSequence = 0xfffffffd; exec: success=false error=Some(UnsatisfiedLocktime) opcode=Some(OP_CSV) final_stack_len=2
test …::poc_sec_09_csv_leaf_presigned_with_unsatisfiable_sequence ... FAILED

All-mode child (nSequence 0xfffffffd) via non-CSV leaf 0: success=true error=None opcode=None final_stack_len=1
test …::poc_sec_09_all_mode_noncsv_leaf_spend_succeeds_control ... ok

same child via CSV leaf 1 (signature WAS produced by the builder): success=false error=Some(UnsatisfiedLocktime) opcode=Some(OP_CSV) final_stack_len=2
test …::poc_sec_09_all_mode_csv_leaf_presigned_unsatisfiable_control ... ok
```

**Impact on bitvmx-client.** Every client timeout path pairs CSV and nSequence. The fix below breaks the client's `ClaimGate` as proposed, so it needs adjusting before it lands.

**Fix.** Add `ProtocolScript::csv_blocks() -> Option<u16>`, set by `timelock` and `verify_winternitz_signature_timelock`, or parsed from a leading `<n> OP_CSV`. In `compute_sighashes`, return an error only when **no** path selected by the input's `SpendMode` is satisfiable under its nSequence (`sequence.is_relative_lock_time() && !disable_flag && sequence.to_relative_lock_time() >= csv`). Examples: `Script{leaf}` on a CSV leaf, or a script-only mode where every selected leaf needs more CSV than the sequence provides. Otherwise warn, or let connections declare the intended leaf. Make `add_linked_message_connection` take the CSV value instead of hard-coding `0`.

---

### SEC-10: `verify_winternitz_signatures_aux(keep_message=true, None)` builds an unspendable leaf

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `scripts.rs:332-357` |

**Description.** With `keep_message`, all message digits are moved back to the main stack and then `OP_PUSHNUM_1` is pushed, so the clean-stack rule fails. `verify_lamport_signatures` already guards this case (`keep_message = extra_check_script.is_some()`, line 383); the Winternitz variant does not. Padding the witness cannot fix it, since the message digits sit above any pad.

**Impact.** Unspendable leaf.

**Reachability.** Each of the 20 client call sites passes `true, Some(..)`, derives `keep_message` from `extra_check_scripts.is_some()`, or passes `false, None`, so this is latent. One call site has a commented-out `//None` (`cardinal/slot.rs:938`), so the footgun is real.

**Attack scenario.** No attacker is needed. A developer passes `keep_message = true` with no consumer script (for example by uncommenting that `//None`). The API accepts it, and every pre-signed spend through that leaf is permanently invalid, which locks the output if no other path exists.

**PoC.** `tests/security_poc/poc_sec_10_winternitz_keep_message_unspendable.rs`: `poc_sec_10_winternitz_keep_message_unspendable`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_10_
```
Result (FAILS, i.e. reproduces):
```
keep_message=true, extra=None, valid witness: success=false error=None opcode=None final_stack_len=9
test …::poc_sec_10_winternitz_keep_message_unspendable ... FAILED
```

**Impact on bitvmx-client.** No client call passes `keep_message = true` without an extra script.

**Fix.** Return an error when `keep_message && extra_check_script.is_none()`, or derive `keep_message` from the presence of the extra script, as the Lamport variant does.

---

### SEC-11: External node txid ignored for `txid: None` connections

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `builder/protocol.rs:81-88` (`add_external_transaction_with_txid` stores `Node.txid`); `types/connection.rs:93-98` (`ConnectionType::Internal::txid()` returns all-zeros); `builder/protocol.rs:248-255` (puts that txid in the child input); `graph/graph.rs:492-507` (`sort()` filters external nodes, so `update_transaction_ids` never patches them). |

**Description.** The two sources of truth, `Node.txid` and the connection txid, are never compared. A connection from an external-with-txid node made with `txid: None` uses the all-zeros txid.

**Impact.** Children of such a node spend `0000…0000:n`. They are pre-signed but can never confirm. Fail-safe.

**Reachability.** The client always passes `Some(txid)` (`union/accept_pegin.rs`, `union/dispute_core.rs`), so this is latent.

**Attack scenario.** No attacker is needed. A caller registers a funding transaction with its txid and connects it with `txid: None`, assuming the registered txid is used. Every child is pre-signed over a nonexistent outpoint and can never confirm, so the protocol branch is dead on arrival.

**PoC.** `tests/security_poc/poc_sec_11_external_txid_dropped.rs`: `poc_sec_11_external_txid_dropped`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_11_
```
Result (FAILS, i.e. reproduces):
```
external node txid = 1111111111111111111111111111111111111111111111111111111111111111
child spends        = 0000000000000000000000000000000000000000000000000000000000000000:0 (all-zeros = true)
test …::poc_sec_11_external_txid_dropped ... FAILED
```

**Impact on bitvmx-client.** The client always passes `Some(txid)`.

**Fix.** In `add_connection_aux`, resolve the txid as follows. If `from` is external with `Node.txid = Some(t)`, use `t`, and error if an explicit txid differs. If `from` is external with no known txid and none is supplied, error.

---

### SEC-12: No implicit-fee bound, no `MAX_MONEY` check, unchecked u64 sums

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | (a) No bound on implicit fee: `graph/graph.rs:685-747`. Over-funding is absorbed via `saturating_sub` at line 712, and there is no final `Σin − Σout ≤ cap` check. (b) No `MAX_MONEY` check: `types/output.rs:166-175`, `builder/protocol.rs:137-157`. (c) Unchecked sums: `graph/graph.rs:677` (`transaction_amount += …`), `:564-570`, `builder/builder.rs:200` (`.sum()` of funding). |

**Description and impact.**
- (a) A wrong constant silently burns value as fee. In the PoC, 0.99999 BTC is signed away. Bitcoin Core's default `maxfeerate` would also reject such a pre-signed transaction on broadcast, blocking that branch. This is the designed behaviour when a transaction has no `Recover` output; the client adds one for exactly this reason (`protocol_handler.rs:903, 942`).
- (b) Consensus-invalid outputs above 21 M BTC are accepted. Fail-safe.
- (c) Debug builds panic. Release builds wrap, which yields nonsensical amounts. This needs values above `MAX_MONEY`.

**Attack scenario.** No attacker is needed for (a): a protocol author mistypes an output amount on a transaction without a `Recover` output. The builder signs a transaction that pays the difference (0.99999 BTC in the PoC) to miners, and nothing warns. For (b) and (c), a caller that forwards an unchecked amount from elsewhere gets either an unbroadcastable pre-signed transaction or a process panic.

**PoC.** `tests/security_poc/poc_sec_12_amount_invariants.rs`: `poc_sec_12_excess_value_burned_as_fee`, `poc_sec_12_output_above_max_money_accepted`, `poc_sec_12_amount_sum_overflow_panics`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_12_
```
Result (all three FAIL, i.e. reproduce):
```
compute_minimum_output_values=Ok(()) build_and_sign=Ok(()) implicit fee=99999000 sat
test …::poc_sec_12_excess_value_burned_as_fee ... FAILED

add_p2wpkh_output(2100000000000001 sat) -> Ok(())
test …::poc_sec_12_output_above_max_money_accepted ... FAILED

thread … panicked at src/graph/graph.rs:677:13:
attempt to add with overflow
test …::poc_sec_12_amount_sum_overflow_panics ... FAILED
```

**Impact on bitvmx-client.** Case (a) is covered: the client adds a `Recover` output (`protocol_handler.rs:903, 942`).

**Fix.** Use `Amount::checked_add` / `checked_sum` everywhere. Reject values above `Amount::MAX_MONEY` in `OutputType` constructors and `add_transaction_output`. In `build()`, assert for every internal transaction that `Σprevout ≥ Σout` and that the fee is at most a configurable cap (for example `max_fee_rate × vsize`).

---

### SEC-13: `add_connection` is not atomic

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `builder/protocol.rs:199-266`: `OutputSpec::Auto` appends the output before validation. `graph/graph.rs:214-218`: `add_edge` runs before `set_output_type` validates. |

**Description.** Validation happens after the graph has already been mutated, and nothing is rolled back on error.

**Impact.** After an error the graph still contains the new output and an edge, so `next_transactions`, `get_prevouts` and fee estimation all include it. A caller that logs the error and continues builds and signs a corrupted graph, and would also hit a panic at `protocol.rs:723`.

**Reachability.** The client propagates the error with `?` and discards the protocol.

**Attack scenario.** No attacker is needed. A caller that treats a failed `add_connection` as non-fatal (for example, retrying with a corrected sighash type) ends up with a stray output and a dangling edge on the parent. Fee estimation and prevouts then include the stray output, and later signing either panics or produces transactions that do not match the intended protocol.

**PoC.** `tests/security_poc/poc_sec_13_add_connection_not_atomic.rs`: `poc_sec_13_connect_partial_failure`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_13_
```
Result (FAILS, i.e. reproduces):
```
add_connection -> err=true; parent outputs=1; parent dependencies=["child"]
test …::poc_sec_13_connect_partial_failure ... FAILED
```

**Impact on bitvmx-client.** The client propagates the error and discards the protocol.

**Fix.** Validate everything (indices, sighash/output compatibility, spend mode vs leaves) before mutating anything. Alternatively, run the operation on a clone and swap it in on success.

---

### SEC-14: `':'` in a transaction name panics or misroutes output amounts

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED |
| Location | `graph/graph.rs:541-554`: `key.split(':')`, `parts[1].parse().unwrap()`. |

**Description.** `compute_minimum_output_values` keys amounts by `format!("{name}:{index}")` and decodes them by splitting on `':'`. Names are otherwise only checked for being empty.

**Impact.** A name such as `"fund:a"` panics. A name such as `"x:1"` is decoded as transaction `"x"`, output `1`. The computed amount is then written into another transaction's output, and which write wins depends on HashMap iteration order.

**Reachability.** Names are developer-chosen.

**Attack scenario.** No attacker is needed. A developer names a transaction `"x:1"` while a transaction `"x"` also exists. `compute_minimum_output_values` writes an amount into `x`'s output 1, nondeterministically, and the pre-signed transactions then differ between runs or between participants. A name like `"fund:a"` crashes the process instead.

**PoC.** `tests/security_poc/poc_sec_14_colon_in_tx_name.rs`: `poc_sec_14_colon_in_tx_name`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_14_
```
Result (FAILS, i.e. reproduces):
```
thread … panicked at src/graph/graph.rs:544:56:
called `Result::unwrap()` on an `Err` value: ParseIntError { kind: InvalidDigit }
compute_minimum_output_values panicked: true
test …::poc_sec_14_colon_in_tx_name ... FAILED
```

**Impact on bitvmx-client.** Names are chosen by the client's developers, never by peers.

**Fix.** Key the maps by `(NodeIndex, usize)` instead of formatted strings. Optionally restrict transaction names to `[A-Za-z0-9_\-]`.

---

### SEC-15: Test helpers with a fixed mnemonic and password ship in the production library

| | |
|---|---|
| Severity | Info |
| Status | CONFIRMED |
| Location | `lib.rs:8` declares `pub mod tests;` unconditionally. `tests/utils.rs:85-106` defines `new_key_manager` with the public mnemonic `abandon … about` and the password `secret_password__123ABC`. |

**Description.** The test utilities, including a key-manager constructor with publicly known keys, are part of the production library's public API.

**Impact.** Downstream code can call a key-manager constructor that uses publicly known keys. Any funds sent to those keys can be stolen by anyone. No client import was found.

**Attack scenario.** A downstream integrator copies a pattern from the test utilities into production code and constructs its KeyManager with `tests::utils::new_key_manager`. Every key it derives comes from the public `abandon … about` mnemonic. Anyone who notices can sweep funds sent to those addresses.

**PoC.** No dedicated test. The PoC suite itself is the reproduction: the external integration-test crate `tests/security_poc` imports `protocol_builder::tests::utils::TestContext` from a non-test build of the library.
```
cargo build --tests
```

**Fix.** Use `#[cfg(any(test, feature = "test-utils"))] pub mod tests;` and enable the feature only in `[dev-dependencies]`.

---

### SEC-16: Studio YAML export path traversal via protocol name

| | |
|---|---|
| Severity | Info |
| Status | CONFIRMED |
| Location | `graph/studio_yaml.rs:40-42` (`directory.join(format!("{protocol_name}.yaml"))`); `graph/graph.rs:906-920` (`create_dir_all` + `fs::write`); `builder/protocol.rs:612-623` triggers the export from `visualize()` whenever `PROTOCOL_BUILDER_EXPORT_DIR` is set. |

**Description.** The protocol name is joined into the export path without sanitization.

**Impact.** A protocol name containing `../`, or an absolute path, writes a YAML file outside the export directory with the process's privileges. It also creates directories and follows symlinks.

**Reachability.** Client protocol names are `"{PROGRAM_TYPE}_{Uuid}"`, with the type matched against constants (`protocol_handler.rs`), and the env var is diagnostic-only. Not reachable via the client.

**Attack scenario.** A different integrator derives protocol names from peer-supplied data and runs with `PROTOCOL_BUILDER_EXPORT_DIR` set for diagnostics. A peer supplies a name like `../../home/user/.config/something`, and `visualize()` writes a YAML file at that path, creating directories as needed.

**PoC.** `tests/security_poc/poc_sec_16_studio_yaml_path_traversal.rs`: `poc_sec_16_studio_yaml_path_traversal`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_16_
```
Result (FAILS, i.e. reproduces):
```
export result ok=true ; file written outside export dir: true (/var/folders/…/poc_sec_16_root_…/escaped_sec_16.yaml)
test …::poc_sec_16_studio_yaml_path_traversal ... FAILED
```

**Fix.** Sanitize the name to a single safe path component (`[A-Za-z0-9._-]`, no leading `.`). Verify that the canonicalized result `starts_with` the canonicalized directory, and write via `create_new` or a temp file plus rename.

---

### SEC-17: CPFP speedup inputs' value is paid as fee

| | |
|---|---|
| Severity | Info |
| Status | CONFIRMED (intent unclear) |
| Location | `builder/builder.rs:200-205`: `change = Σfunding − speedup_fee`. The speedup UTXOs are added as inputs (lines 147-181) but their amounts are not included in the change. |

**Description.** The actual fee is `speedup_fee + Σ speedup-UTXO amounts`. The README calls the CPFP child "change-sweeping".

**Impact.** Economic, not security. Client speedup outputs are dust-sized (`OutputType::generic_dust_limit` at `protocol_handler.rs:958`; 540 sat `SPEEDUP_VALUE` in `union/types.rs:123`), so this is at most one dust amount of extra fee per anchor. Any larger speedup output would be burned in full.

**Attack scenario.** No attacker is needed. An integrator uses speedup outputs larger than dust; each CPFP child silently pays their full value to miners on top of the requested fee.

**PoC.** `tests/security_poc/poc_sec_17_speedup_input_value_burned.rs`: `poc_sec_17_speedup_input_value_burned`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_17_
```
Result (FAILS, i.e. reproduces):
```
inputs=150000 outputs=49000 requested fee=1000 actual fee=101000
test …::poc_sec_17_speedup_input_value_burned ... FAILED
```

**Impact on bitvmx-client.** At most one dust amount per anchor.

**Fix.** `change = Σfunding + Σspeedup_amounts − speedup_fee`, with checked arithmetic. Alternatively, if the current behaviour is intended, document it and reject speedup UTXOs above the dust limit.

---

### SEC-18: Index getters panic on out-of-range indices

| | |
|---|---|
| Severity | Info |
| Status | CONFIRMED |
| Location | `graph/graph.rs:260-269` (`get_hashed_message`) indexes `inputs[i]` and `hashed_messages()[j]` (panics at `graph.rs:268`). The same unchecked-index pattern appears in `sign_ecdsa_input` and `sign_taproot_input` (`protocol.rs:308-309, 366-367`), `get_script_to_spend` (`protocol.rs:596`) and `transaction_to_send` (`protocol.rs:465`). |

**Description.** Public getters index into the graph without bounds checks, so a bad index panics instead of returning an error. bitvmx-client forwards `IncomingBitVMXApiMessages::GetHashedMessage(id, name, vout, leaf)` straight into `get_hashed_message` (`src/bitvmx/api.rs:969`), and its main loop turns a panic into a coordinated shutdown (`src/main.rs:127`).

**Impact.** Robustness: a caller that passes a stale or wrong index crashes the process instead of handling an error.

**Attack scenario.** No attacker is needed. A caller computes an input index from an older version of a transaction and calls `get_hashed_message`; the process panics instead of getting an error.

**PoC.** `tests/security_poc/poc_sec_18_index_getter_panics.rs`: `poc_sec_18_out_of_range_input_index_panics`, `poc_sec_18_out_of_range_message_index_panics`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_18_
```
Result (both FAIL, i.e. reproduce):
```
thread … panicked at src/graph/graph.rs:268:23:
index out of bounds: the len is 1 but the index is 7
test …::poc_sec_18_out_of_range_input_index_panics ... FAILED

thread … panicked at src/graph/graph.rs:268:63:
index out of bounds: the len is 2 but the index is 9
test …::poc_sec_18_out_of_range_message_index_panics ... FAILED
```

**Impact on bitvmx-client.** The indices come from L2's `GetHashedMessage`, and L2 is trusted. Another identity reaches it only if the broker allow list admits it (client SEC-03).

**Fix.** Use `.get()` and return `GraphError`.

---

### SEC-19: `scripts::kickoff` lacks the trailing `OP_PUSHNUM_1` of its sibling templates

| | |
|---|---|
| Severity | Info |
| Status | CONFIRMED |
| Location | `scripts.rs:584-598` |

**Description.** Every other `CHECKSIGVERIFY + ots_checksig` template ends with `OP_PUSHNUM_1`; `kickoff` does not. With `keep_message = false`, `winternitz_checksig` consumes all its inputs (it ends in `EQUALVERIFY`), so with the standard witness layout the stack ends empty and the spend fails. Every check in the leaf is a `*VERIFY` opcode, so one extra truthy item at the bottom of the witness is never consumed and satisfies the clean-stack rule. The leaf is therefore spendable, but only with a witness layout that differs from every sibling template.

**Impact.** A template inconsistency. Tooling that builds the standard witness for this leaf produces failing spends. Unused by the client.

**Attack scenario.** No attacker is needed. A protocol adopts `kickoff` and assembles witnesses the same way as for `verify_winternitz_signatures`. Every kickoff spend fails until someone discovers the extra bottom-of-stack item.

**PoC.** `tests/security_poc/poc_sec_19_kickoff_missing_trailing_true.rs`: `poc_sec_19_kickoff_fails_with_standard_witness`. Controls: `poc_sec_19_sibling_template_same_witness_control` (same keys and witness through `verify_winternitz_signatures` succeed) and `poc_sec_19_kickoff_spends_with_bottom_padding_control` (one extra `0x01` at the bottom of the witness makes the kickoff spend succeed).
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_19_
```
Result (PoC FAILS, i.e. reproduces; both controls pass):
```
control: success=true error=None opcode=None final_stack_len=1
test …::poc_sec_19_sibling_template_same_witness_control ... ok

kickoff leaf with valid schnorr + 3 valid WOTS sigs: success=false error=None opcode=None final_stack_len=0
test …::poc_sec_19_kickoff_fails_with_standard_witness ... FAILED

kickoff, witness with one extra 0x01 at the bottom: success=true error=None opcode=None final_stack_len=1
test …::poc_sec_19_kickoff_spends_with_bottom_padding_control ... ok
```

**Fix.** Append `OP_PUSHNUM_1`. Add a script-execution test for every template in `scripts.rs`; there is currently none for `kickoff`, `initial_stages`, `stage_from_3_and_upward` or `linked_message_*`.

---

### SEC-20: `stage_from_3_and_upward` overwrites bob's selection key metadata

| | |
|---|---|
| Severity | Info |
| Status | CONFIRMED |
| Location | `scripts.rs:706-717`. Both keys are added as `selection_{stage}` at the same position, and `keys` is a `HashMap`, so the second insert overwrites the first. |

**Description.** Only the `ScriptKey` metadata is lost; the script itself still checks both keys.

**Impact.** Anything that derives the witness or the key list from `get_keys()` cannot sign or verify bob's selection digit for this leaf. `stage_from_3_and_upward` has no callers in the client.

**Attack scenario.** No attacker is needed. A future caller assembles the stage-3 witness from `get_keys()`. Bob's selection key is missing from the list, so the witness lacks bob's WOTS signature and that bisection step cannot be taken.

**PoC.** `tests/security_poc/poc_sec_20_stage3_selection_key_overwritten.rs`: `poc_sec_20_stage3_selection_key_overwritten`.
```
cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_20_
```
Result (FAILS, i.e. reproduces):
```
key name=stage_3_0 pos=0 derivation_index=0
key name=selection_3 pos=1 derivation_index=2
bob derivation_index=1, alice derivation_index=2
assertion `left == right` failed: every WOTS key verified by the script must be registered  left: 2 right: 3
test …::poc_sec_20_stage3_selection_key_overwritten ... FAILED
```

**Fix.** Use distinct names and positions (`selection_{stage}_bob` at `n`, `selection_{stage}_alice` at `n+1`). Make `add_key` reject duplicate names and positions.

---

## 4. PoC tests

The PoCs live in `tests/security_poc/`, one module per finding, named `poc_sec_NN_<slug>`. Every test
asserts the secure or intended behaviour, so a failing test means the finding reproduces. Tests whose
name ends in `_control` are positive controls and are expected to pass. `harness.rs` runs the
builder's real output through `bitcoin-scriptexec` (BIP341/BIP143 sighashes, `OP_CSV` against the
actual nSequence, the clean-stack rule), so it is a faithful consensus check for these scripts.

```
cargo test --test security_poc -- --nocapture --test-threads=1
```

Result at `74a3dc3`: `9 passed; 26 failed`. All 26 failures are the findings reproducing; the 9 passes
are the controls.

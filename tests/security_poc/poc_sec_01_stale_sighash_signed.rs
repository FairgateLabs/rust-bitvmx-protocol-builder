//! SEC-01: `sign()` signs the sighashes cached by `build()` without checking that the
//! graph is unchanged. `ProtocolBuilderError::ProtocolNotBuilt` exists but is never used.
//!
//! - `poc_sec_01_stale_sighash_after_mutation`: a mutation between build() and sign()
//!   (here `compute_minimum_output_values()`, which rewrites Auto amounts and therefore
//!   txids/prevouts) yields a signature over a stale message.
//! - `poc_sec_01_stale_signature_valid_for_pre_mutation_tx`: when the parent has a
//!   fixed txid (external funding UTXO) and the mutation only changes the child's own
//!   outputs, the stale signature is VALID for the pre-mutation child. With a `Recover`
//!   output that version keeps the 540-sat placeholder, so whoever holds the signature
//!   can broadcast a tx that pays ~99.5% of the input as fee. Single-sig ECDSA is used
//!   for simplicity; for MuSig2 inputs the key manager signs the message stored at
//!   `generate_nonce` time, and every co-signer learns the aggregate.
//!
//! Both tests FAIL while the finding reproduces.

use std::str::FromStr;

use bitcoin::{
    secp256k1::{Message, Secp256k1},
    sighash::{Prevouts, SighashCache},
    taproot::LeafVersion,
    Amount, EcdsaSighashType, ScriptBuf, TapLeafHash, TapSighashType, Transaction, Txid,
};
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    scripts::{self, SignMode},
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::{AmountType, OutputType},
    },
};

#[test]
fn poc_sec_01_stale_sighash_after_mutation() {
    let tc = TestContext::new("poc_sec_01a").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let leaf = scripts::check_signature(&k, SignMode::Single);
    let mut p = Protocol::new("sec_01a");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(OutputType::taproot(AmountType::Auto, &k, &[leaf.clone()]).unwrap()),
        "child",
        InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}
        .add_p2wpkh_output(&mut p, "child", 5_000, &km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap())
        .unwrap();

    p.build(km, "sec_01a").unwrap();
    let r = p.compute_minimum_output_values(); // mutation after build
    let s = p.sign(km, "sec_01a").map(|_| ());
    println!("compute_minimum_output_values -> {r:?}; sign -> {s:?}");
    if s.is_err() {
        return; // secure: refused to sign stale state
    }

    let start = p.transaction_by_name("start").unwrap().clone();
    let child = p.transaction_by_name("child").unwrap().clone();
    let fresh = SighashCache::new(&child)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[start.output[0].clone()]),
            TapLeafHash::from_script(leaf.get_script(), LeafVersion::TapScript),
            TapSighashType::All,
        )
        .unwrap();
    let signed = p.get_hashed_message("child", 0, 0).unwrap().unwrap();
    println!("start output value now {} sat; child spends {} ; start txid now {}", start.output[0].value.to_sat(), child.input[0].previous_output, start.compute_txid());
    println!("signed msg  {signed}\ncurrent msg {}", hex::encode(fresh.as_ref() as &[u8]));
    assert_eq!(signed.as_ref(), AsRef::<[u8]>::as_ref(&fresh), "signature covers a stale sighash");
}

#[test]
fn poc_sec_01_stale_signature_valid_for_pre_mutation_tx() {
    let tc = TestContext::new("poc_sec_01b").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let ext_txid = Txid::from_str(&"22".repeat(32)).unwrap();
    let funding = 100_000u64;

    let mut p = Protocol::new("sec_01b");
    p.add_connection(
        "fund",
        "ext",
        OutputSpec::Auto(OutputType::segwit_key(funding, &k).unwrap()),
        "tx",
        InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
        None,
        Some(ext_txid),
    )
    .unwrap();
    p.add_transaction_output("tx", &OutputType::segwit_key(AmountType::Recover, &k).unwrap())
        .unwrap();

    p.build(km, "sec_01b").unwrap(); // sighash cached over the placeholder amount
    let old_tx = p.transaction_by_name("tx").unwrap().clone();
    p.compute_minimum_output_values().unwrap(); // mutation after build()
    p.sign(km, "sec_01b").unwrap();
    let new_tx = p.transaction_by_name("tx").unwrap().clone();
    let sig = p.input_ecdsa_signature("tx", 0).unwrap().unwrap();

    let spk = ScriptBuf::new_p2wpkh(&k.wpubkey_hash().unwrap());
    let sighash = |tx: &Transaction| {
        Message::from(
            SighashCache::new(tx)
                .p2wpkh_signature_hash(0, &spk, Amount::from_sat(funding), EcdsaSighashType::All)
                .unwrap(),
        )
    };
    let secp = Secp256k1::verification_only();
    let valid_old = secp.verify_ecdsa(&sighash(&old_tx), &sig.signature, &k.inner).is_ok();
    let valid_new = secp.verify_ecdsa(&sighash(&new_tx), &sig.signature, &k.inner).is_ok();
    let out = |tx: &Transaction| tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();

    println!(
        "both versions spend {}; input {} sat",
        old_tx.input[0].previous_output, funding
    );
    println!(
        "pre-mutation  tx {}: outputs {} sat, fee {} sat, signature valid = {}",
        old_tx.compute_txid(),
        out(&old_tx),
        funding - out(&old_tx),
        valid_old
    );
    println!(
        "current       tx {}: outputs {} sat, fee {} sat, signature valid = {}",
        new_tx.compute_txid(),
        out(&new_tx),
        funding - out(&new_tx),
        valid_new
    );
    assert!(
        !valid_old,
        "stale signature is a valid authorization of the pre-mutation tx (fee {} sat)",
        funding - out(&old_tx)
    );
}

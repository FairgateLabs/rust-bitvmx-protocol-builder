//! SEC-02: connecting an existing input (`InputSpec::Index`) to an output never updates
//! the TxIn's `previous_output.vout` (`update_transaction_ids` patches only the txid).
//! The graph and the sighash prevout say output N; the transaction actually spends
//! output M. Duplicate outpoints are also accepted.
//!
//! - `poc_sec_02_p2wpkh_signature_valid_for_wrong_outpoint`: the graph says
//!   child <- parent:1 and other <- parent:0, but both spend parent:0, and both carry
//!   valid ECDSA signatures (identical P2WPKH connectors).
//! - `poc_sec_02_taproot_signature_valid_for_wrong_outpoint`: same with identical
//!   Taproot connectors. BIP341 commits to the outpoints as listed in the tx plus the
//!   amount and scriptPubKey of each spent output; when the stale and intended outputs
//!   are identical the digests are equal, so the wrong-outpoint signature is valid.
//! - `poc_sec_02_duplicate_outpoint_in_one_tx`: a transaction with two inputs spending
//!   the same outpoint (consensus-invalid, bad-txns-inputs-duplicate) is pre-signed.
//!
//! All tests FAIL while the finding reproduces.

use bitcoin::{
    hashes::Hash,
    secp256k1::{Message, Secp256k1},
    sighash::SighashCache,
    Amount, EcdsaSighashType, OutPoint, ScriptBuf, Sequence,
};
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    scripts::{self, SignMode},
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::OutputType,
        InputArgs,
    },
};

use crate::harness::{exec_tapscript, prevouts_from_protocol, short};

#[test]
fn poc_sec_02_p2wpkh_signature_valid_for_wrong_outpoint() {
    let tc = TestContext::new("poc_sec_02a").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let b = ProtocolBuilder {};
    let mut p = Protocol::new("sec_02a");
    b.add_p2wpkh_output(&mut p, "parent", 10_000, &k).unwrap();
    b.add_p2wpkh_output(&mut p, "parent", 10_000, &k).unwrap();
    p.add_connection(
        "to_other",
        "parent",
        OutputSpec::Index(0),
        "other",
        InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
        None,
        None,
    )
    .unwrap();
    b.add_p2wpkh_output(&mut p, "other", 5_000, &k).unwrap();
    // "child" has a pre-declared input (as add_timelock_input does) and is then
    // connected to connector 1 via InputSpec::Index.
    p.add_transaction_input(
        Hash::all_zeros(),
        0,
        "child",
        Sequence::ENABLE_RBF_NO_LOCKTIME,
        &SpendMode::Segwit,
        &SighashType::ecdsa_all(),
    )
    .unwrap();
    p.add_connection("to_child", "parent", OutputSpec::Index(1), "child", InputSpec::Index(0), None, None)
        .unwrap();
    b.add_p2wpkh_output(&mut p, "child", 5_000, &k).unwrap();
    p.build_and_sign(km, "sec_02a").unwrap();

    let spk = ScriptBuf::new_p2wpkh(&k.wpubkey_hash().unwrap());
    let secp = Secp256k1::verification_only();
    let check = |name: &str| {
        let tx = p.transaction_by_name(name).unwrap();
        let sig = p.input_ecdsa_signature(name, 0).unwrap().unwrap();
        let m = SighashCache::new(tx)
            .p2wpkh_signature_hash(0, &spk, Amount::from_sat(10_000), EcdsaSighashType::All)
            .unwrap();
        (
            tx.input[0].previous_output,
            secp.verify_ecdsa(&Message::from(m), &sig.signature, &k.inner).is_ok(),
        )
    };
    let (child_op, child_ok) = check("child");
    let (other_op, other_ok) = check("other");
    let parent1 = OutPoint { txid: p.transaction_by_name("parent").unwrap().compute_txid(), vout: 1 };
    println!("child spends {child_op} (graph says {parent1}); signature valid on-chain: {child_ok}");
    println!("other spends {other_op}; signature valid on-chain: {other_ok}");
    assert!(
        !(child_ok && other_ok && child_op == other_op),
        "two valid pre-signed txs spend the same outpoint"
    );
}

#[test]
fn poc_sec_02_taproot_signature_valid_for_wrong_outpoint() {
    let tc = TestContext::new("poc_sec_02b").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let w = km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap();
    let connector = OutputType::taproot(10_000u64, &k, &[scripts::check_signature(&k, SignMode::Single)]).unwrap();
    let b = ProtocolBuilder {};
    let mut p = Protocol::new("sec_02b");
    p.add_transaction_output("parent", &connector).unwrap(); // parent:0
    p.add_transaction_output("parent", &connector).unwrap(); // parent:1 (identical)

    p.add_connection(
        "to_other",
        "parent",
        OutputSpec::Index(0),
        "other",
        InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
        None,
        None,
    )
    .unwrap();
    b.add_p2wpkh_output(&mut p, "other", 5_000, &w).unwrap();

    // Placeholder vout 0 (as add_timelock_input / client code do), then wired to parent:1.
    p.add_transaction_input(
        Hash::all_zeros(),
        0,
        "child",
        Sequence::ENABLE_RBF_NO_LOCKTIME,
        &SpendMode::Script { leaf: 0 },
        &SighashType::taproot_all(),
    )
    .unwrap();
    p.add_connection("to_child", "parent", OutputSpec::Index(1), "child", InputSpec::Index(0), None, None)
        .unwrap();
    b.add_p2wpkh_output(&mut p, "child", 5_000, &w).unwrap();
    p.build_and_sign(km, "sec_02b").unwrap();

    let spend = |name: &str| {
        let sig = p.input_taproot_script_spend_signature(name, 0, 0).unwrap().unwrap();
        let mut args = InputArgs::new_taproot_script_args(0);
        args.push_taproot_signature(sig).unwrap();
        let tx = p.transaction_to_send(name, &[args]).unwrap();
        let res = exec_tapscript(&tx, prevouts_from_protocol(&p, &tx), 0);
        (tx.input[0].previous_output, res)
    };
    let (child_op, child_res) = spend("child");
    let (other_op, other_res) = spend("other");
    println!("child (graph: parent:1) spends {child_op}: {}", short(&child_res));
    println!("other (graph: parent:0) spends {other_op}: {}", short(&other_res));
    assert!(
        !(child_res.success && other_res.success && child_op == other_op),
        "two valid Taproot pre-signed txs spend the same outpoint"
    );
}

#[test]
fn poc_sec_02_duplicate_outpoint_in_one_tx() {
    let tc = TestContext::new("poc_sec_02c").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let b = ProtocolBuilder {};
    let mut p = Protocol::new("sec_02c");
    b.add_p2wpkh_output(&mut p, "parent", 10_000, &k).unwrap();
    for name in ["c1", "c2"] {
        p.add_connection(
            name,
            "parent",
            OutputSpec::Index(0),
            "child",
            InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
            None,
            None,
        )
        .unwrap();
    }
    b.add_p2wpkh_output(&mut p, "child", 5_000, &k).unwrap();
    let r = p.build_and_sign(km, "sec_02c").map(|_| ());
    let child = p.transaction_by_name("child").unwrap();
    let ins: Vec<_> = child.input.iter().map(|i| i.previous_output).collect();
    println!("build_and_sign -> {r:?}; child inputs: {ins:?}");
    assert!(r.is_err() || ins[0] != ins[1], "pre-signed tx with duplicate inputs (consensus-invalid)");
}

//! SEC-09: a leaf's CSV requirement and the spending input's nSequence are set
//! independently and never cross-checked.
//!
//! - `poc_sec_09_plain_checksig_leaf_spendable_control` (PASSES): harness positive
//!   control, a non-CSV leaf spend succeeds.
//! - `poc_sec_09_csv_leaf_presigned_with_unsatisfiable_sequence` (FAILS while
//!   reproducing): `Script{leaf}` on a CSV leaf with no connection timelock is pre-signed
//!   with an nSequence that can never satisfy OP_CSV.
//! - `poc_sec_09_all_mode_noncsv_leaf_spend_succeeds_control` and
//!   `poc_sec_09_all_mode_csv_leaf_presigned_unsatisfiable_control` (both PASS):
//!   `SpendMode::All` over [CHECKSIG, timelock(N)] with `timelock: None` (the shape of
//!   bitvmx-client's ClaimGate stopper txs) legitimately pre-signs a CSV leaf the child
//!   is not meant to use. A fix must therefore only reject the case where NO selected
//!   path is satisfiable.

use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    scripts::{self, SignMode},
    tests::utils::TestContext,
    types::input::SpendMode,
};

use crate::harness::{build_leaf_spend, build_single_leaf_spend, exec_tapscript, prevouts_from_protocol, short};

#[test]
fn poc_sec_09_plain_checksig_leaf_spendable_control() {
    let tc = TestContext::new("poc_sec_09a").unwrap();
    let key = tc.key_manager().derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let leaf = scripts::check_signature(&key, SignMode::Single);
    let (protocol, tx) = build_single_leaf_spend(&tc, leaf, None, |_| {}).unwrap();
    let res = exec_tapscript(&tx, prevouts_from_protocol(&protocol, &tx), 0);
    println!("control (no CSV): {}", short(&res));
    assert!(res.success, "harness positive control must succeed: {}", short(&res));
}

#[test]
fn poc_sec_09_csv_leaf_presigned_with_unsatisfiable_sequence() {
    let tc = TestContext::new("poc_sec_09b").unwrap();
    let key = tc.key_manager().derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    // Leaf requires 10 blocks of relative timelock.
    let leaf = scripts::timelock(10, &key, SignMode::Single);

    // Connection created without (or with an insufficient) timelock: the builder
    // must either refuse, or produce a spendable transaction.
    match build_single_leaf_spend(&tc, leaf, None, |_| {}) {
        Err(e) => println!("builder rejected inconsistent CSV/nSequence: {e:?}"),
        Ok((protocol, tx)) => {
            let seq = tx.input[0].sequence;
            let res = exec_tapscript(&tx, prevouts_from_protocol(&protocol, &tx), 0);
            println!("input nSequence = {:#010x}; exec: {}", seq.to_consensus_u32(), short(&res));
            assert!(
                res.success,
                "builder signed an UNSPENDABLE pre-signed tx (CSV leaf, nSequence {:#010x}): {}",
                seq.to_consensus_u32(),
                short(&res)
            );
        }
    }
}

fn all_mode_leaves(tc: &TestContext) -> Vec<protocol_builder::scripts::ProtocolScript> {
    let k = tc.key_manager().derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    vec![
        scripts::check_signature(&k, SignMode::Single),
        scripts::timelock(10, &k, SignMode::Single),
    ]
}

fn all_mode() -> SpendMode {
    SpendMode::All { key_path_sign: SignMode::Single }
}

#[test]
fn poc_sec_09_all_mode_noncsv_leaf_spend_succeeds_control() {
    let tc = TestContext::new("poc_sec_09c").unwrap();
    let (p, tx) = build_leaf_spend(&tc, all_mode_leaves(&tc), all_mode(), 0, None, |_| {}).unwrap();
    let res = exec_tapscript(&tx, prevouts_from_protocol(&p, &tx), 0);
    println!(
        "All-mode child (nSequence {:#010x}) via non-CSV leaf 0: {}",
        tx.input[0].sequence.to_consensus_u32(),
        short(&res)
    );
    assert!(res.success);
}

#[test]
fn poc_sec_09_all_mode_csv_leaf_presigned_unsatisfiable_control() {
    let tc = TestContext::new("poc_sec_09d").unwrap();
    let (p, tx) = build_leaf_spend(&tc, all_mode_leaves(&tc), all_mode(), 1, None, |_| {}).unwrap();
    let res = exec_tapscript(&tx, prevouts_from_protocol(&p, &tx), 0);
    println!(
        "same child via CSV leaf 1 (signature WAS produced by the builder): {}",
        short(&res)
    );
    assert!(!res.success, "CSV leaf is expected to be unsatisfiable for this child");
}

//! SEC-04: SpendMode leaf selection.
//!
//! - `poc_sec_04_empty_scripts_list_signs_all_leaves` (FAILS while reproducing):
//!   `SpendMode::Scripts { leaves: vec![] }` is treated as "all leaves" by
//!   `select_leaves`, so the builder pre-signs every leaf (fail-open).
//! - `poc_sec_04_out_of_range_leaf_panics` (FAILS while reproducing):
//!   `SpendMode::Script { leaf: N }` with N out of range panics (`leaves[i]`).
//! - `poc_sec_04_unintended_leaf_spends_child_control` (PASSES): the over-signed leaf
//!   lets the same child confirm through a leaf the caller did not intend.
//! - `poc_sec_04_unintended_leaf_signature_bound_to_child_control` (PASSES): the extra
//!   signature is SIGHASH_ALL over the same child, so it cannot authorize a modified tx.

use std::panic::{catch_unwind, AssertUnwindSafe};

use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    scripts::{self, SignMode},
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::OutputType,
    },
};

use crate::harness::{build_leaf_spend, exec_tapscript, prevouts_from_protocol, short};

fn leaves(tc: &TestContext) -> Vec<protocol_builder::scripts::ProtocolScript> {
    let k = tc.key_manager().derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    vec![
        scripts::check_signature(&k, SignMode::Single),
        scripts::timelock(1, &k, SignMode::Single),
    ]
}

fn protocol_with(tc: &TestContext, mode: SpendMode) -> Protocol {
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let mut p = Protocol::new("sec_04");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(OutputType::taproot(10_000u64, &k, &leaves(tc)).unwrap()),
        "child",
        InputSpec::Auto(SighashType::taproot_all(), mode),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}
        .add_p2wpkh_output(&mut p, "child", 5_000, &km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap())
        .unwrap();
    p
}

#[test]
fn poc_sec_04_empty_scripts_list_signs_all_leaves() {
    let tc = TestContext::new("poc_sec_04a").unwrap();
    let mut p = protocol_with(&tc, SpendMode::Scripts { leaves: vec![] });
    let r = p.build_and_sign(tc.key_manager(), "sec_04");
    if let Err(e) = r {
        println!("rejected: {e:?}");
        return;
    }
    let s0 = p.input_taproot_script_spend_signature("child", 0, 0).unwrap();
    let s1 = p.input_taproot_script_spend_signature("child", 0, 1).unwrap();
    println!("Scripts{{leaves: []}} -> leaf0 signed: {}, leaf1 signed: {}", s0.is_some(), s1.is_some());
    assert!(s0.is_none() && s1.is_none(), "empty leaf selection pre-signed every leaf");
}

#[test]
fn poc_sec_04_out_of_range_leaf_panics() {
    let tc = TestContext::new("poc_sec_04b").unwrap();
    let mut p = protocol_with(&tc, SpendMode::Script { leaf: 5 });
    let r = catch_unwind(AssertUnwindSafe(|| p.build_and_sign(tc.key_manager(), "sec_04")));
    println!("build_and_sign with leaf=5 of 2 panicked: {}", r.is_err());
    assert!(r.is_ok(), "out-of-range leaf index must be an error, not a panic");
}

#[test]
fn poc_sec_04_unintended_leaf_spends_child_control() {
    let tc = TestContext::new("poc_sec_04c").unwrap();
    // Caller "meant" only leaf 1 but passed an empty list; leaf 0 is signed anyway.
    let mode = SpendMode::Scripts { leaves: vec![] };
    let (p, tx) = build_leaf_spend(&tc, leaves(&tc), mode, 0, None, |_| {}).unwrap();
    let res = exec_tapscript(&tx, prevouts_from_protocol(&p, &tx), 0);
    println!("child via unintended leaf 0: {}", short(&res));
    assert!(res.success);
}

#[test]
fn poc_sec_04_unintended_leaf_signature_bound_to_child_control() {
    let tc = TestContext::new("poc_sec_04d").unwrap();
    let mode = SpendMode::Scripts { leaves: vec![] };
    let (p, mut tx) = build_leaf_spend(&tc, leaves(&tc), mode, 0, None, |_| {}).unwrap();
    let prevouts = prevouts_from_protocol(&p, &tx);
    // Alter the child's outputs (value moved to fee): same leaf, same signature.
    tx.output[0].value = bitcoin::Amount::from_sat(1_000);
    let res = exec_tapscript(&tx, prevouts, 0);
    println!("same signature on a modified child: {}", short(&res));
    assert!(!res.success);
}

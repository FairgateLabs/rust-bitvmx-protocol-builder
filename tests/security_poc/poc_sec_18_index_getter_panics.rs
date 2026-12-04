//! SEC-18: `Protocol::get_hashed_message(tx, input_index, message_index)` indexes
//! `node.inputs[input_index]` and `hashed_messages()[message_index]` without bounds
//! checks (graph/graph.rs:260-269). bitvmx-client forwards the API message
//! `GetHashedMessage(id, name, vout, leaf)` straight into it, and its main loop turns
//! any panic into a coordinated shutdown.
//!
//! Both tests FAIL while the finding reproduces (panic instead of Err).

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

fn built(tc: &TestContext) -> Protocol {
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let mut p = Protocol::new("sec_18");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(
            OutputType::taproot(10_000u64, &k, &[scripts::check_signature(&k, SignMode::Single)]).unwrap(),
        ),
        "child",
        InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}
        .add_p2wpkh_output(&mut p, "child", 5_000, &km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap())
        .unwrap();
    p.build(km, "sec_18").unwrap();
    p
}

#[test]
fn poc_sec_18_out_of_range_input_index_panics() {
    let tc = TestContext::new("poc_sec_18a").unwrap();
    let mut p = built(&tc);
    let r = catch_unwind(AssertUnwindSafe(|| p.get_hashed_message("child", 7, 0).map(|_| ())));
    println!("get_hashed_message(child, input 7, msg 0) panicked: {}", r.is_err());
    assert!(r.is_ok(), "out-of-range input index must be an error, not a panic");
}

#[test]
fn poc_sec_18_out_of_range_message_index_panics() {
    let tc = TestContext::new("poc_sec_18b").unwrap();
    let mut p = built(&tc);
    let r = catch_unwind(AssertUnwindSafe(|| p.get_hashed_message("child", 0, 9).map(|_| ())));
    println!("get_hashed_message(child, input 0, msg 9) panicked: {}", r.is_err());
    assert!(r.is_ok(), "out-of-range message index must be an error, not a panic");
}

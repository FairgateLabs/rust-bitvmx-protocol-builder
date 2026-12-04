//! SEC-13: `add_connection` is not atomic. `OutputSpec::Auto` appends the output and
//! `TransactionGraph::connect` adds the edge BEFORE `set_output_type` validates the
//! sighash/output compatibility. On error the protocol keeps the new output and a
//! dangling edge (child appears as a dependency, prevout is wired).
//!
//! FAILS while the finding reproduces.

use bitcoin::{hashes::Hash, Sequence};
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::Protocol,
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::OutputType,
    },
};

#[test]
fn poc_sec_13_connect_partial_failure() {
    let tc = TestContext::new("poc_sec_13").unwrap();
    let k = tc.key_manager().derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let mut p = Protocol::new("sec_13");
    p.add_transaction("parent").unwrap();
    p.add_transaction_input(
        Hash::all_zeros(),
        0,
        "child",
        Sequence::ENABLE_RBF_NO_LOCKTIME,
        &SpendMode::Segwit,
        &SighashType::ecdsa_all(),
    )
    .unwrap();

    let r = p.add_connection(
        "bad",
        "parent",
        OutputSpec::Auto(OutputType::taproot(10_000u64, &k, &[]).unwrap()),
        "child",
        InputSpec::Index(0),
        None,
        None,
    )
    .map(|_| ());
    let outputs = p.get_output_count("parent").unwrap();
    let deps = p.next_transactions("parent").unwrap();
    println!("add_connection -> err={}; parent outputs={outputs}; parent dependencies={deps:?}", r.is_err());
    assert!(r.is_err(), "taproot output into ECDSA input must be rejected");
    assert!(deps.is_empty() && outputs == 0, "failed add_connection left partial state");
}

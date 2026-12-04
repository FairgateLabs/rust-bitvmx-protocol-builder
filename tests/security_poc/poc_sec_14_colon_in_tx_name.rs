//! SEC-14: `compute_minimum_output_values` keys amounts by `format!("{name}:{index}")`
//! and decodes with `key.split(':')`, `parts[1].parse().unwrap()`. A transaction name
//! containing ':' panics (or, for names like "x:1", writes the amount into output 1
//! of a DIFFERENT transaction "x"). Names are otherwise only checked for emptiness.
//!
//! FAILS while the finding reproduces.

use std::panic::{catch_unwind, AssertUnwindSafe};

use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
    },
};

#[test]
fn poc_sec_14_colon_in_tx_name() {
    let tc = TestContext::new("poc_sec_14").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let b = ProtocolBuilder {};
    let mut p = Protocol::new("sec_14");
    b.add_p2wpkh_output(&mut p, "fund:a", 10_000, &k).unwrap();
    p.add_connection(
        "c",
        "fund:a",
        OutputSpec::Index(0),
        "child",
        InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
        None,
        None,
    )
    .unwrap();
    b.add_p2wpkh_output(&mut p, "child", 5_000, &k).unwrap();

    let r = catch_unwind(AssertUnwindSafe(|| p.compute_minimum_output_values()));
    println!("compute_minimum_output_values panicked: {}", r.is_err());
    assert!(r.is_ok(), "panic on a transaction name containing ':'");
}

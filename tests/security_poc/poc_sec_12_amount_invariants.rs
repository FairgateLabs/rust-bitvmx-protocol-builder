//! SEC-12: amount handling lacks basic invariants.
//!  (a) no upper bound on implicit fee: excess parent value silently becomes fee.
//!  (b) no MAX_MONEY check on output values.
//!  (c) unchecked u64 addition in compute_tx_amount -> panic (debug) / wrap (release).
//!
//! All three tests FAIL while the finding reproduces.

use std::panic::{catch_unwind, AssertUnwindSafe};

use bitcoin::Amount;
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::OutputType,
    },
};

#[test]
fn poc_sec_12_excess_value_burned_as_fee() {
    let tc = TestContext::new("poc_sec_12a").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let mut p = Protocol::new("sec_12a");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(OutputType::segwit_key(100_000_000u64, &k).unwrap()), // 1 BTC
        "child",
        InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}.add_p2wpkh_output(&mut p, "child", 1_000, &k).unwrap();
    let r1 = p.compute_minimum_output_values();
    let r2 = p.build_and_sign(km, "sec_12a").map(|_| ());
    let child = p.transaction_by_name("child").unwrap();
    let fee = 100_000_000 - child.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
    println!("compute_minimum_output_values={r1:?} build_and_sign={r2:?} implicit fee={fee} sat");
    assert!(r1.is_err() || r2.is_err(), "builder signed a tx burning {fee} sat as fee without error");
}

#[test]
fn poc_sec_12_output_above_max_money_accepted() {
    let tc = TestContext::new("poc_sec_12b").unwrap();
    let k = tc.key_manager().derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let too_much = Amount::MAX_MONEY.to_sat() + 1;
    let mut p = Protocol::new("sec_12b");
    let r = ProtocolBuilder {}.add_p2wpkh_output(&mut p, "tx", too_much, &k).map(|_| ());
    println!("add_p2wpkh_output({too_much} sat) -> {r:?}");
    assert!(r.is_err(), "output value above MAX_MONEY accepted");
}

#[test]
fn poc_sec_12_amount_sum_overflow_panics() {
    let tc = TestContext::new("poc_sec_12c").unwrap();
    let k = tc.key_manager().derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let b = ProtocolBuilder {};
    let mut p = Protocol::new("sec_12c");
    b.add_p2wpkh_output(&mut p, "tx", u64::MAX / 2 + 1, &k).unwrap();
    b.add_p2wpkh_output(&mut p, "tx", u64::MAX / 2 + 1, &k).unwrap();
    let r = catch_unwind(AssertUnwindSafe(|| p.compute_minimum_output_values()));
    println!("compute_minimum_output_values panicked: {} (result if not: {:?})", r.is_err(), r.as_ref().ok());
    assert!(matches!(r, Ok(Err(_))), "overflow must be a checked error");
}

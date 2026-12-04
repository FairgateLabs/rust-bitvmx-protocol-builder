//! SEC-11: a transaction registered with `add_external_transaction_with_txid(name, T)`
//! and then connected with `add_connection(.., txid: None)` produces children whose
//! input spends txid 0000..00: `ConnectionType::internal().txid()` is all-zeros and
//! `update_transaction_ids()` skips external nodes, so the stored node txid T is
//! never used.
//!
//! FAILS while the finding reproduces.

use std::str::FromStr;

use bitcoin::{Txid, hashes::Hash};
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
fn poc_sec_11_external_txid_dropped() {
    let tc = TestContext::new("poc_sec_11").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let t = Txid::from_str("1111111111111111111111111111111111111111111111111111111111111111").unwrap();

    let mut p = Protocol::new("sec_11");
    p.add_external_transaction_with_txid("ext", t).unwrap();
    p.add_connection(
        "c",
        "ext",
        OutputSpec::Auto(OutputType::segwit_key(10_000u64, &k).unwrap()),
        "child",
        InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}.add_p2wpkh_output(&mut p, "child", 5_000, &k).unwrap();
    p.build_and_sign(km, "sec_11").unwrap();

    let prev = p.transaction_by_name("child").unwrap().input[0].previous_output;
    println!("external node txid = {t}");
    println!("child spends        = {prev} (all-zeros = {})", prev.txid == Txid::all_zeros());
    assert_eq!(prev.txid, t, "child must spend the registered external txid");
}

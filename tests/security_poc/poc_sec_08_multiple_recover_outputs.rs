//! SEC-08: two `AmountType::Recover` outputs in one transaction get amounts that depend
//! on HashMap iteration order.
//!
//! `compute_minimum_output_values` (graph/graph.rs:550-606) iterates
//! `recover_outputs: HashMap<String, NodeIndex>` and gives each recover output
//! "parents - every other output - fee", reading the other recover output's CURRENT
//! value. The first one visited takes the surplus and the second keeps the 540-sat
//! placeholder. std's HashMap is randomly seeded per instance and per process, so two
//! honest participants building the same protocol can derive different output amounts
//! and therefore different txids.
//!
//! FAILS while the finding reproduces (more than one distinct txid across identical builds).

use std::{collections::BTreeMap, str::FromStr};

use bitcoin::Txid;
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::Protocol,
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::{AmountType, OutputType},
    },
};

#[test]
fn poc_sec_08_two_recover_outputs_order_dependent() {
    let tc = TestContext::new("poc_sec_08").unwrap();
    let km = tc.key_manager();
    let a = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let b = km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap();
    let ext = Txid::from_str(&"33".repeat(32)).unwrap();

    let mut seen: BTreeMap<String, (u64, u64, usize)> = BTreeMap::new();
    for _ in 0..32 {
        let mut p = Protocol::new("sec_08");
        p.add_connection(
            "fund",
            "ext",
            OutputSpec::Auto(OutputType::segwit_key(100_000u64, &a).unwrap()),
            "tx",
            InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
            None,
            Some(ext),
        )
        .unwrap();
        p.add_transaction_output("tx", &OutputType::segwit_key(AmountType::Recover, &a).unwrap())
            .unwrap();
        p.add_transaction_output("tx", &OutputType::segwit_key(AmountType::Recover, &b).unwrap())
            .unwrap();
        p.compute_minimum_output_values().unwrap();
        let tx = p.transaction_by_name("tx").unwrap();
        let e = seen
            .entry(tx.compute_txid().to_string())
            .or_insert((tx.output[0].value.to_sat(), tx.output[1].value.to_sat(), 0));
        e.2 += 1;
    }
    for (txid, (o0, o1, n)) in &seen {
        println!("txid {txid}: out0={o0} out1={o1} (seen {n}/32)");
    }
    assert_eq!(seen.len(), 1, "identical protocol definitions produced different transactions");
}

//! SEC-17: `speedup_transactions` adds the speedup UTXOs as inputs but computes change
//! only from the funding UTXOs (`change = total_funding - speedup_fee`). The value of
//! every speedup input is paid as extra fee, so the real fee != `speedup_fee`.
//!
//! FAILS while the finding reproduces.

use std::str::FromStr;

use bitcoin::Txid;
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::ProtocolBuilder,
    tests::utils::TestContext,
    types::{output::SpeedupData, Utxo},
};

#[test]
fn poc_sec_17_speedup_input_value_burned() {
    let tc = TestContext::new("poc_sec_17").unwrap();
    let km = tc.key_manager();
    let k0 = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let k1 = km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap();
    let ta = Txid::from_str("aa".repeat(32).as_str()).unwrap();
    let tb = Txid::from_str("bb".repeat(32).as_str()).unwrap();

    let speedup_value = 100_000u64;
    let funding_value = 50_000u64;
    let speedup_fee = 1_000u64;
    let speedups = vec![SpeedupData::new(Utxo::new(ta, 0, speedup_value, &k0))];
    let funding = vec![Utxo::new(tb, 1, funding_value, &k1)];

    let tx = ProtocolBuilder {}
        .speedup_transactions(&speedups, funding, &k1, speedup_fee, km)
        .unwrap();
    let out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let fee = speedup_value + funding_value - out;
    println!("inputs={} outputs={} requested fee={} actual fee={}", speedup_value + funding_value, out, speedup_fee, fee);
    assert_eq!(fee, speedup_fee, "speedup input value silently paid as fee");
}

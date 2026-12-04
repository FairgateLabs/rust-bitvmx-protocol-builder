//! SEC-07: `Protocol` is deserialized (e.g. `Protocol::load` from storage) without any
//! structural validation: edge indices, node_indexes, hashed message lengths, and
//! OutputType.script_pubkey vs (internal_key, leaves) are all trusted. A tampered or
//! corrupted record makes `build()` panic (index out of bounds) instead of erroring.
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
        output::OutputType,
    },
};

#[test]
fn poc_sec_07_tampered_record_panics_on_build() {
    let tc = TestContext::new("poc_sec_07").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let mut p = Protocol::new("sec_07");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(OutputType::taproot(10_000u64, &k, &[]).unwrap()),
        "child",
        InputSpec::Auto(SighashType::taproot_all(), SpendMode::KeyOnly { key_path_sign: protocol_builder::scripts::SignMode::Single }),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}.add_p2wpkh_output(&mut p, "child", 5_000, &km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap()).unwrap();

    let yaml = serde_yaml::to_string(&p).unwrap();
    assert!(yaml.contains("output_index: 0"));
    let tampered = yaml.replace("output_index: 0", "output_index: 7");
    let mut loaded: Protocol = serde_yaml::from_str(&tampered).expect("deserialization accepts tampered graph");

    let r = catch_unwind(AssertUnwindSafe(|| loaded.build(km, "sec_07").map(|_| ())));
    println!("build() on tampered protocol panicked: {} (result: {:?})", r.is_err(), r.as_ref().ok());
    assert!(r.is_ok(), "malformed stored protocol must yield an error, not a panic");
}

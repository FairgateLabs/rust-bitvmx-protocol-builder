//! SEC-20: `stage_from_3_and_upward` registers BOTH previous-selection keys (bob and
//! alice) under the same name `selection_{stage}` and the same position. `keys` is a
//! HashMap, so bob's key metadata is silently overwritten. The script still checks both
//! keys; only the `ScriptKey` metadata is lost.
//!
//! FAILS while the finding reproduces.

use key_manager::{key_type::BitcoinKeyType, winternitz::WinternitzType};
use protocol_builder::{
    scripts::{self, SignMode},
    tests::utils::TestContext,
};

#[test]
fn poc_sec_20_stage3_selection_key_overwritten() {
    let tc = TestContext::new("poc_sec_20").unwrap();
    let km = tc.key_manager();
    let agg = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let interval = vec![km.next_winternitz(4, WinternitzType::HASH160).unwrap()];
    let bob = km.next_winternitz(1, WinternitzType::HASH160).unwrap();
    let alice = km.next_winternitz(1, WinternitzType::HASH160).unwrap();

    let s = scripts::stage_from_3_and_upward(3, &agg, &interval, &bob, &alice, SignMode::Aggregate)
        .unwrap();
    let keys = s.get_keys();
    for k in &keys {
        println!("key name={} pos={} derivation_index={}", k.name(), k.key_position(), k.derivation_index());
    }
    let bob_idx = bob.derivation_index().unwrap();
    println!("bob derivation_index={bob_idx}, alice derivation_index={}", alice.derivation_index().unwrap());

    assert_eq!(keys.len(), interval.len() + 2, "every WOTS key verified by the script must be registered");
    assert!(keys.iter().any(|k| k.derivation_index() == bob_idx), "bob's selection key missing");
}

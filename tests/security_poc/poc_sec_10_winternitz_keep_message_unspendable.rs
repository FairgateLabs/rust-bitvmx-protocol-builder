//! SEC-10: `verify_winternitz_signatures_aux(.., keep_message = true, extra = None)`
//! moves every message digit back onto the main stack and then pushes OP_1, so the
//! leaf always ends with message_size + 1 stack items and violates the tapscript
//! clean-stack rule. The API accepts this combination silently.
//! (`verify_lamport_signatures` guards the same case: keep_message = extra.is_some().)
//!
//! FAILS while the finding reproduces.

use key_manager::{key_type::BitcoinKeyType, winternitz::WinternitzType};
use protocol_builder::{
    scripts::{self, SignMode},
    tests::utils::TestContext,
};

use crate::harness::{build_single_leaf_spend, exec_tapscript, prevouts_from_protocol, short};

#[test]
fn poc_sec_10_winternitz_keep_message_unspendable() {
    let tc = TestContext::new("poc_sec_10").unwrap();
    let km = tc.key_manager();
    let key = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let w = km.next_winternitz(4, WinternitzType::HASH160).unwrap();
    let named = vec![("value", &w)];
    let leaf = scripts::verify_winternitz_signatures_aux(&key, &named, SignMode::Single, true, None)
        .expect("builder accepts keep_message=true without consumer script");
    let (p, tx) = build_single_leaf_spend(&tc, leaf, None, |a| {
        let sig = km.sign_winternitz_message_by_pubkey(&[1, 2, 3, 4], &w).unwrap();
        a.push_winternitz_signature(sig);
    })
    .unwrap();
    let res = exec_tapscript(&tx, prevouts_from_protocol(&p, &tx), 0);
    println!("keep_message=true, extra=None, valid witness: {}", short(&res));
    assert!(res.success, "leaf is unspendable with a valid witness: {}", short(&res));
}

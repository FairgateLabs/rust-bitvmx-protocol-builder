//! SEC-19: `scripts::kickoff` omits the trailing OP_PUSHNUM_1 that every other
//! "CHECKSIGVERIFY + ots_checksig" template has. `ots_checksig(.., false)` consumes all
//! its inputs, so with the standard witness layout the leaf ends with an empty stack and
//! fails. Every check in the leaf is a *VERIFY opcode, so one extra truthy element at
//! the BOTTOM of the witness stack is never consumed and satisfies the clean-stack rule.
//!
//! - `poc_sec_19_sibling_template_same_witness_control` (PASSES): identical keys and
//!   witness through `verify_winternitz_signatures` succeed.
//! - `poc_sec_19_kickoff_fails_with_standard_witness` (FAILS while reproducing).
//! - `poc_sec_19_kickoff_spends_with_bottom_padding_control` (PASSES): the leaf spends
//!   with one extra 0x01 at the bottom of the witness.

use key_manager::{
    key_type::BitcoinKeyType,
    winternitz::{WinternitzPublicKey, WinternitzType},
};
use protocol_builder::{
    scripts::{self, SignMode},
    tests::utils::TestContext,
    types::InputArgs,
};

use crate::harness::{build_single_leaf_spend, exec_tapscript, prevouts_from_protocol, short};

fn three_keys(tc: &TestContext) -> Vec<WinternitzPublicKey> {
    (0..3)
        .map(|_| tc.key_manager().next_winternitz(4, WinternitzType::HASH160).unwrap())
        .collect()
}

/// Push winternitz signatures so that keys[0] ends up on top (it is verified first).
fn push_wots(tc: &TestContext, keys: &[WinternitzPublicKey], args: &mut InputArgs) {
    for k in keys.iter().rev() {
        let sig = tc
            .key_manager()
            .sign_winternitz_message_by_pubkey(&[1, 2, 3, 4], k)
            .unwrap();
        args.push_winternitz_signature(sig);
    }
}

fn run_kickoff(label: &str, pad: bool) -> bitcoin_scriptexec::ExecutionResult {
    let tc = TestContext::new(label).unwrap();
    let key = tc.key_manager().derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let w = three_keys(&tc);
    let leaf = scripts::kickoff(&key, &w[0], &w[1], &w[2], SignMode::Single).unwrap();
    let (p, tx) = build_single_leaf_spend(&tc, leaf, None, |a| {
        if pad {
            a.push_slice(&[0x01]); // bottom-of-stack padding, never touched by the script
        }
        push_wots(&tc, &w, a);
    })
    .unwrap();
    exec_tapscript(&tx, prevouts_from_protocol(&p, &tx), 0)
}

#[test]
fn poc_sec_19_sibling_template_same_witness_control() {
    let tc = TestContext::new("poc_sec_19a").unwrap();
    let key = tc.key_manager().derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let w = three_keys(&tc);
    let named = vec![("a", &w[0]), ("b", &w[1]), ("c", &w[2])];
    let leaf = scripts::verify_winternitz_signatures(&key, &named, SignMode::Single).unwrap();
    let (p, tx) = build_single_leaf_spend(&tc, leaf, None, |a| push_wots(&tc, &w, a)).unwrap();
    let res = exec_tapscript(&tx, prevouts_from_protocol(&p, &tx), 0);
    println!("control: {}", short(&res));
    assert!(res.success, "control must succeed: {}", short(&res));
}

#[test]
fn poc_sec_19_kickoff_fails_with_standard_witness() {
    let res = run_kickoff("poc_sec_19b", false);
    println!("kickoff leaf with valid schnorr + 3 valid WOTS sigs: {}", short(&res));
    assert!(res.success, "kickoff leaf fails with the standard witness layout: {}", short(&res));
}

#[test]
fn poc_sec_19_kickoff_spends_with_bottom_padding_control() {
    let res = run_kickoff("poc_sec_19c", true);
    println!("kickoff, witness with one extra 0x01 at the bottom: {}", short(&res));
    assert!(res.success, "kickoff leaf should be spendable with a padded witness: {}", short(&res));
}

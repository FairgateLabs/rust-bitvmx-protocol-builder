//! SEC-05: `key_path_sign: SignMode::Skip` is ignored for the Taproot key path.
//!
//! `OutputType::taproot_key_only_signature` (types/output.rs:851-900) only branches on
//! `SignMode::Aggregate`; every other mode, including `Skip`, falls through to
//! `sign_schnorr_message_with_tap_tweak(internal_key)`. Script leaves honour `Skip`
//! (output.rs:810-812), so the two paths disagree.
//!
//! - `poc_sec_05_all_skip_still_signs_key_path` (FAILS while reproducing): internal key
//!   held by the KeyManager -> the key path is signed anyway.
//! - `poc_sec_05_keyonly_skip_with_foreign_key_errors_control` (PASSES): internal key not
//!   held -> sign() errors with KeyPairNotFound for the whole protocol.

use bitcoin::{
    secp256k1::{Message, PublicKey as SecpPublicKey, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache},
    PublicKey, TapSighashType,
};
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    scripts::{self, SignMode},
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::OutputType,
    },
};

#[test]
fn poc_sec_05_all_skip_still_signs_key_path() {
    let tc = TestContext::new("poc_sec_05").unwrap();
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let out = OutputType::taproot(
        10_000u64,
        &k,
        &[scripts::check_signature(&k, SignMode::Skip)],
    )
    .unwrap();

    let mut p = Protocol::new("sec_05");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(out.clone()),
        "child",
        InputSpec::Auto(
            SighashType::taproot_all(),
            SpendMode::All { key_path_sign: SignMode::Skip },
        ),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}
        .add_p2wpkh_output(&mut p, "child", 5_000, &km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap())
        .unwrap();
    p.build_and_sign(km, "sec_05").unwrap();

    let leaf_sig = p.input_taproot_script_spend_signature("child", 0, 0).unwrap();
    let key_sig = p.input_taproot_key_spend_signature("child", 0).unwrap();

    // Independently verify the key-path signature against the tweaked output key.
    let start = p.transaction_by_name("start").unwrap().clone();
    let child = p.transaction_by_name("child").unwrap().clone();
    let sighash = SighashCache::new(&child)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&[start.output[0].clone()]), TapSighashType::All)
        .unwrap();
    let output_key = out.get_taproot_spend_info().unwrap().unwrap().output_key().to_x_only_public_key();
    let secp = Secp256k1::verification_only();
    let valid = key_sig.map(|s| {
        secp.verify_schnorr(&s.signature, &Message::from(sighash), &output_key).is_ok()
    });

    println!(
        "leaf with SignMode::Skip signed: {} | key path with key_path_sign: Skip signed: {} (valid for child: {:?})",
        leaf_sig.is_some(),
        key_sig.is_some(),
        valid
    );
    assert!(
        key_sig.is_none(),
        "key path was signed although key_path_sign: SignMode::Skip was requested"
    );
}

#[test]
fn poc_sec_05_keyonly_skip_with_foreign_key_errors_control() {
    let tc = TestContext::new("poc_sec_05b").unwrap();
    let km = tc.key_manager();
    let secp = Secp256k1::new();
    let foreign = PublicKey::new(SecpPublicKey::from_secret_key(
        &secp,
        &SecretKey::from_slice(&[7u8; 32]).unwrap(),
    ));
    let out = OutputType::taproot(10_000u64, &foreign, &[]).unwrap();

    let mut p = Protocol::new("sec_05b");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(out),
        "child",
        InputSpec::Auto(
            SighashType::taproot_all(),
            SpendMode::KeyOnly { key_path_sign: SignMode::Skip },
        ),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}
        .add_p2wpkh_output(&mut p, "child", 5_000, &km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap())
        .unwrap();
    let r = p.build_and_sign(km, "sec_05b").map(|_| ());
    println!("KeyOnly{{Skip}} with an internal key the KeyManager does not hold -> {r:?}");
    assert!(r.is_err(), "documents the fail-closed variant: Skip still tries to sign");
}

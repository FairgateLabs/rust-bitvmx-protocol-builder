//! SEC-03: `OutputType::ecdsa_script_sighash` (types/output.rs:713-732) passes the P2WSH
//! *scriptPubKey* (`OP_0 <sha256(script)>`) to rust-bitcoin's
//! `SighashCache::p2wsh_signature_hash(input_index, witness_script, ..)`, which uses its
//! argument verbatim as the BIP143 scriptCode. BIP143 requires the witnessScript, so
//! every ECDSA signature the builder produces for a `SegwitScript` (P2WSH) input is over
//! the wrong digest and fails consensus.
//!
//! - `poc_sec_03_builder_signed_p2wsh_spend_is_invalid` FAILS while the finding reproduces.
//! - `poc_sec_03_correct_bip143_sighash_spends_control` PASSES (the harness accepts a
//!   correctly signed P2WSH spend of the same tx).

use bitcoin::{
    opcodes::all::OP_CHECKSIG,
    secp256k1::{Message, Secp256k1},
    sighash::SighashCache,
    EcdsaSighashType, ScriptBuf,
};
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    scripts::{ProtocolScript, SignMode},
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::OutputType,
        InputArgs,
    },
};

use crate::harness::{exec_p2wsh, prevouts_from_protocol, short};

fn setup(tc: &TestContext) -> (Protocol, bitcoin::PublicKey, ScriptBuf) {
    let km = tc.key_manager();
    let k = km.derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let witness_script = ScriptBuf::builder()
        .push_key(&k)
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let ps = ProtocolScript::new(witness_script.clone(), &k, SignMode::Single);
    let mut p = Protocol::new("sec_03");
    p.add_connection(
        "c",
        "start",
        OutputSpec::Auto(OutputType::segwit_script(10_000u64, &ps).unwrap()),
        "child",
        InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
        None,
        None,
    )
    .unwrap();
    ProtocolBuilder {}
        .add_p2wpkh_output(&mut p, "child", 5_000, &km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap())
        .unwrap();
    p.build_and_sign(km, "sec_03").unwrap();
    (p, k, witness_script)
}

#[test]
fn poc_sec_03_builder_signed_p2wsh_spend_is_invalid() {
    let tc = TestContext::new("poc_sec_03").unwrap();
    let (mut p, k, ws) = setup(&tc);
    let sig = p.input_ecdsa_signature("child", 0).unwrap().unwrap();
    let mut args = InputArgs::new_segwit_args();
    args.push_ecdsa_signature(sig).unwrap();
    let tx = p.transaction_to_send("child", &[args]).unwrap();
    let prevouts = prevouts_from_protocol(&p, &tx);

    let res = exec_p2wsh(&tx, prevouts.clone(), 0);

    // What the builder signed vs what BIP143 requires.
    let cached = p.get_hashed_message("child", 0, 0).unwrap().unwrap();
    let mut cache = SighashCache::new(&tx);
    let correct = cache
        .p2wsh_signature_hash(0, &ws, prevouts[0].value, EcdsaSighashType::All)
        .unwrap();
    let spk_as_code = cache
        .p2wsh_signature_hash(0, &prevouts[0].script_pubkey, prevouts[0].value, EcdsaSighashType::All)
        .unwrap();
    let secp = Secp256k1::verification_only();
    let valid_correct = secp.verify_ecdsa(&Message::from(correct), &sig.signature, &k.inner).is_ok();
    println!("cached msg == sighash(scriptCode = scriptPubKey): {}", cached == Message::from(spk_as_code));
    println!("signature valid over BIP143 sighash(scriptCode = witnessScript): {valid_correct}");
    println!("P2WSH spend executed with SegwitV0 rules: {}", short(&res));
    assert!(res.success, "builder-produced P2WSH spend fails consensus: {}", short(&res));
}

#[test]
fn poc_sec_03_correct_bip143_sighash_spends_control() {
    let tc = TestContext::new("poc_sec_03c").unwrap();
    let (p, k, ws) = setup(&tc);
    let unsigned = p.transaction_to_send("child", &[InputArgs::new_segwit_args()]).unwrap();
    let prevouts = prevouts_from_protocol(&p, &unsigned);
    let correct = SighashCache::new(&unsigned)
        .p2wsh_signature_hash(0, &ws, prevouts[0].value, EcdsaSighashType::All)
        .unwrap();
    let raw = tc.key_manager().sign_ecdsa_message(&Message::from(correct), &k).unwrap();
    let mut args = InputArgs::new_segwit_args();
    args.push_ecdsa_signature(bitcoin::ecdsa::Signature { signature: raw, sighash_type: EcdsaSighashType::All })
        .unwrap();
    let tx = p.transaction_to_send("child", &[args]).unwrap();
    let res = exec_p2wsh(&tx, prevouts, 0);
    println!("control (signature over witnessScript-based BIP143 sighash): {}", short(&res));
    assert!(res.success, "harness must accept a correctly signed P2WSH spend");
}

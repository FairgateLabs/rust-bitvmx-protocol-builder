//! Shared helpers for the PoC suite.
//!
//! Executes builder-produced spends with `bitcoin-scriptexec`:
//! - Tapscript context: BIP341 sighash and Schnorr verification against the real
//!   prevouts, OP_CSV against the real nSequence, the 1000-element stack limit, and the
//!   tapscript clean-stack rule (`success` requires exactly one truthy element).
//! - SegwitV0 context (P2WSH): the executed witness script is the BIP143 scriptCode.
//!
//! Note: scriptexec's default `Options` enable OP_CAT (non-consensus); none of the
//! scripts exercised here use OP_CAT.

#![allow(dead_code)]

use bitcoin::{taproot::LeafVersion, ScriptBuf, TapLeafHash, Transaction, TxOut};
use bitcoin_scriptexec::{Exec, ExecCtx, ExecutionResult, Options, TxTemplate};
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    errors::ProtocolBuilderError,
    scripts::ProtocolScript,
    tests::utils::TestContext,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::OutputType,
        InputArgs,
    },
};

/// Executes the tapscript leaf revealed in `tx.input[input_idx].witness`
/// (witness = [stack items..., leaf script, control block]).
pub fn exec_tapscript(tx: &Transaction, prevouts: Vec<TxOut>, input_idx: usize) -> ExecutionResult {
    let witness: Vec<Vec<u8>> = tx.input[input_idx].witness.to_vec();
    let n = witness.len();
    assert!(n >= 2, "witness must contain at least script + control block");
    let script = ScriptBuf::from(witness[n - 2].clone());
    let stack = witness[..n - 2].to_vec();
    let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
    let mut exec = Exec::new(
        ExecCtx::Tapscript,
        Options::default(),
        TxTemplate {
            tx: tx.clone(),
            prevouts,
            input_idx,
            taproot_annex_scriptleaf: Some((leaf_hash, None)),
        },
        script,
        stack,
    )
    .expect("Exec::new");
    loop {
        if let Err(res) = exec.exec_next() {
            return res.clone();
        }
    }
}

/// Executes a P2WSH spend (witness = [stack items..., witness script]) in SegwitV0
/// context. scriptexec uses the executed witness script as the BIP143 scriptCode and
/// the prevout amount, i.e. consensus semantics for a script without OP_CODESEPARATOR.
pub fn exec_p2wsh(tx: &Transaction, prevouts: Vec<TxOut>, input_idx: usize) -> ExecutionResult {
    let witness: Vec<Vec<u8>> = tx.input[input_idx].witness.to_vec();
    let n = witness.len();
    assert!(n >= 1, "witness must contain the witness script");
    let script = ScriptBuf::from(witness[n - 1].clone());
    let stack = witness[..n - 1].to_vec();
    let mut exec = Exec::new(
        ExecCtx::SegwitV0,
        Options::default(),
        TxTemplate {
            tx: tx.clone(),
            prevouts,
            input_idx,
            taproot_annex_scriptleaf: None,
        },
        script,
        stack,
    )
    .expect("Exec::new");
    loop {
        if let Err(res) = exec.exec_next() {
            return res.clone();
        }
    }
}

/// Prevouts as the transaction actually references them (outpoint txid:vout),
/// resolved against transactions inside the protocol.
pub fn prevouts_from_protocol(protocol: &Protocol, tx: &Transaction) -> Vec<TxOut> {
    tx.input
        .iter()
        .map(|i| {
            let parent = protocol
                .transaction_by_id(&i.previous_output.txid)
                .expect("parent transaction must be in protocol");
            parent.output[i.previous_output.vout as usize].clone()
        })
        .collect()
}

/// start --(taproot output whose leaves are `leaves`)--> child (spends `leaf`), with one
/// P2WPKH output on child. Signs with build_and_sign, then assembles the witness for
/// `leaf`: `prepare` pushes items first (bottom of stack), the leaf's Schnorr signature
/// is pushed last (top of stack).
pub fn build_leaf_spend(
    tc: &TestContext,
    leaves: Vec<ProtocolScript>,
    spend_mode: SpendMode,
    leaf: usize,
    timelock: Option<u16>,
    prepare: impl FnOnce(&mut InputArgs),
) -> Result<(Protocol, Transaction), ProtocolBuilderError> {
    let km = tc.key_manager();
    let key = km.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let mut protocol = Protocol::new("leaf_spend");
    protocol.add_connection(
        "c",
        "start",
        OutputSpec::Auto(OutputType::taproot(10_000u64, &key, &leaves)?),
        "child",
        InputSpec::Auto(SighashType::taproot_all(), spend_mode),
        timelock,
        None,
    )?;
    let out_key = km.derive_keypair(BitcoinKeyType::P2wpkh, 1).unwrap();
    ProtocolBuilder {}.add_p2wpkh_output(&mut protocol, "child", 5_000, &out_key)?;
    protocol.build_and_sign(km, "leaf_spend")?;

    let sig = protocol
        .input_taproot_script_spend_signature("child", 0, leaf)?
        .expect("selected leaf must be signed");
    let mut args = InputArgs::new_taproot_script_args(leaf);
    prepare(&mut args);
    args.push_taproot_signature(sig)?;
    let tx = protocol.transaction_to_send("child", &[args])?;
    Ok((protocol, tx))
}

/// Single-leaf convenience wrapper: one leaf, `SpendMode::Script { leaf: 0 }`.
pub fn build_single_leaf_spend(
    tc: &TestContext,
    leaf: ProtocolScript,
    timelock: Option<u16>,
    prepare: impl FnOnce(&mut InputArgs),
) -> Result<(Protocol, Transaction), ProtocolBuilderError> {
    build_leaf_spend(tc, vec![leaf], SpendMode::Script { leaf: 0 }, 0, timelock, prepare)
}

pub fn short(res: &ExecutionResult) -> String {
    format!(
        "success={} error={:?} opcode={:?} final_stack_len={}",
        res.success,
        res.error,
        res.opcode,
        res.final_stack.len()
    )
}

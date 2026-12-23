use std::{
    collections::HashMap,
    fmt::{Display, Formatter},
};

use bitcoin::{
    key::{Secp256k1, UntweakedPublicKey},
    secp256k1::All,
    taproot::{TaprootBuilder, TaprootSpendInfo},
    PublicKey, ScriptBuf, XOnlyPublicKey,
};

use bitcoin_script_functions::signatures::winternitz::winternitz_checksig;
use bitcoin_script_stack::stack::StackTracker;
use bitcoin_scriptexec::treepp::*;
use itertools::Itertools;
use key_manager::{
    errors::LamportError,
    lamport::LamportPublicKey,
    winternitz::{WinternitzPublicKey, WinternitzType},
};
use serde::{Deserialize, Serialize};

use crate::{errors::ScriptError, graph::estimate::script_num_size};

const SCHNORR_SIG_SIZE: usize = 64;
const ECDSA_SIG_SIZE: usize = 73;
const WINTERNITZ_SIG_OVERHEAD_FACTOR: usize = 25;
const LAMPORT_SIG_OVERHEAD_FACTOR: usize = 32;
/// Maximum size in bytes of the preimage accepted by [`reveal_secret`].
pub const MAX_SECRET_SIZE: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum KeyType {
    EcdsaKey,
    XOnlyKey,
    WinternitzKey {
        key_type: WinternitzType,
        message_size: usize,
    },
    LamportKey(LamportPublicKey),
}

impl KeyType {
    pub fn ecdsa() -> Self {
        KeyType::EcdsaKey
    }

    pub fn x_only() -> Self {
        KeyType::XOnlyKey
    }

    pub fn winternitz(key: &WinternitzPublicKey) -> Result<Self, ScriptError> {
        Ok(KeyType::WinternitzKey {
            key_type: key.key_type(),
            message_size: key.message_size()?,
        })
    }

    pub fn lamport(key: &LamportPublicKey) -> Result<Self, ScriptError> {
        Ok(KeyType::LamportKey(key.clone()))
    }

    pub fn lamport_public_key(&self) -> Result<&LamportPublicKey, ScriptError> {
        match self {
            KeyType::LamportKey(key) => Ok(key),
            _ => Err(ScriptError::InvalidKeyType(
                "Lamport".to_string(),
                self.to_string(),
            )),
        }
    }

    pub fn winternitz_message_size(&self) -> Result<usize, ScriptError> {
        match self {
            KeyType::WinternitzKey { message_size, .. } => Ok(*message_size),
            _ => Err(ScriptError::InvalidKeyType(
                "Winternitz".to_string(),
                self.to_string(),
            )),
        }
    }
}

impl Display for KeyType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            KeyType::WinternitzKey { .. } => "Winternitz",
            KeyType::LamportKey { .. } => "Lamport",
            KeyType::EcdsaKey => "Ecdsa",
            KeyType::XOnlyKey => "XOnly",
        };
        write!(f, "{}", name)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptKey {
    name: String,
    key_type: KeyType,
    key_position: u32,
    derivation_index: u32,
}

impl ScriptKey {
    pub fn new(name: &str, derivation_index: u32, key_type: KeyType, key_position: u32) -> Self {
        Self {
            name: name.to_string(),
            key_type,
            key_position,
            derivation_index,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn derivation_index(&self) -> u32 {
        self.derivation_index
    }

    pub fn key_type(&self) -> KeyType {
        self.key_type.clone()
    }

    pub fn key_position(&self) -> u32 {
        self.key_position
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
// Controls how the script is signed using the verifying key
pub enum SignMode {
    // No signature is required
    Skip,
    // The script is signed using the verifying key in ecdsa mode
    Single,
    // The script is signed using the verifying key in musig2 mode
    Aggregate,
}

impl Display for SignMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            SignMode::Skip => write!(f, "SignMode::Skip"),
            SignMode::Single => write!(f, "SignMode::Single"),
            SignMode::Aggregate => write!(f, "SignMode::Aggregate"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StackItem {
    /// Schnorr signature (64 bytes +1 if non-default sighash).
    SchnorrSig { non_default_sighash: bool },
    /// DER-encoded ECDSA signature (use 73B worst case) +1 if non-default sighash.
    EcdsaSig { non_default_sighash: bool },
    /// Winternitz signature (size depends on the key type).
    WinternitzSig { size: usize },
    /// Lamport signature (size depends on the key type).
    LamportSig { size: usize },
    /// Raw item of a known length (e.g., pubkeys, data pushes).
    Raw { size: usize },
}

impl StackItem {
    pub fn new_schnorr_sig(non_default_sighash: bool) -> Self {
        StackItem::SchnorrSig {
            non_default_sighash,
        }
    }

    pub fn new_ecdsa_sig(non_default_sighash: bool) -> Self {
        StackItem::EcdsaSig {
            non_default_sighash,
        }
    }

    pub fn new_winternitz_sig(
        winternitz_pubkey: &WinternitzPublicKey,
    ) -> Result<Self, ScriptError> {
        let size = (winternitz_pubkey.message_size()? + winternitz_pubkey.checksum_size()?)
            * WINTERNITZ_SIG_OVERHEAD_FACTOR;

        Ok(StackItem::WinternitzSig { size })
    }

    pub fn new_lamport_sig() -> Self {
        StackItem::LamportSig {
            size: LAMPORT_SIG_OVERHEAD_FACTOR,
        }
    }

    pub fn new_raw(size: usize) -> Self {
        StackItem::Raw { size }
    }

    pub fn size(&self) -> usize {
        match self {
            StackItem::SchnorrSig {
                non_default_sighash,
            } => SCHNORR_SIG_SIZE + usize::from(*non_default_sighash),
            StackItem::EcdsaSig {
                non_default_sighash,
            } => ECDSA_SIG_SIZE + usize::from(*non_default_sighash),
            StackItem::WinternitzSig { size } => *size,
            StackItem::LamportSig { size } => *size,
            StackItem::Raw { size } => *size,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolScript {
    script: ScriptBuf,
    keys: HashMap<String, ScriptKey>,
    verifying_key: Option<PublicKey>,
    sign_mode: SignMode,
    items: Vec<StackItem>,
}

impl ProtocolScript {
    pub fn new(script: ScriptBuf, verifying_key: &PublicKey, sign_mode: SignMode) -> Self {
        Self {
            script,
            keys: HashMap::new(),
            verifying_key: Some(*verifying_key),
            sign_mode,
            items: Vec::new(),
        }
    }

    pub fn new_unspendable(script: ScriptBuf) -> Self {
        Self {
            script,
            keys: HashMap::new(),
            verifying_key: None,
            sign_mode: SignMode::Skip,
            items: Vec::new(),
        }
    }

    pub fn add_key(
        &mut self,
        name: &str,
        derivation_index: u32,
        key_type: KeyType,
        key_position: u32,
    ) -> Result<(), ScriptError> {
        if name.trim().is_empty() {
            return Err(ScriptError::EmptyScriptName);
        }
        let key = ScriptKey::new(name, derivation_index, key_type, key_position);
        self.keys.insert(key.name().to_string(), key);

        Ok(())
    }

    pub fn get_key(&self, name: &str) -> Option<ScriptKey> {
        self.keys.get(name).cloned()
    }

    // Returns the keys in ascending order using their key_position.
    pub fn get_keys(&self) -> Vec<ScriptKey> {
        self.keys
            .values()
            .cloned()
            .sorted_by(|a, b| Ord::cmp(&a.key_position(), &b.key_position()))
            .collect()
    }

    pub fn get_verifying_key(&self) -> Option<PublicKey> {
        self.verifying_key
    }

    pub fn get_script(&self) -> &ScriptBuf {
        &self.script
    }

    pub fn add_stack_item(&mut self, item: StackItem) {
        self.items.push(item);
    }

    pub fn stack_items(&self) -> Vec<StackItem> {
        self.items.clone()
    }

    pub fn sign_mode(&self) -> SignMode {
        self.sign_mode
    }

    pub fn skip_signing(&self) -> bool {
        self.sign_mode == SignMode::Skip
    }

    pub fn normal_signing(&self) -> bool {
        self.sign_mode == SignMode::Single
    }

    pub fn aggregate_signing(&self) -> bool {
        self.sign_mode == SignMode::Aggregate
    }

    pub fn set_assert_leaf_id(&mut self, leaf_id: u32) {
        let original_script = self.script.clone();
        self.script = script!(
            { leaf_id }
            OP_EQUALVERIFY
            { original_script }
        )
        .compile();

        self.add_stack_item(StackItem::Raw {
            size: script_num_size(leaf_id),
        });
    }
}

pub fn op_return_script(data: Vec<u8>) -> Result<ProtocolScript, ScriptError> {
    let script = script!(OP_RETURN { data }).compile();

    let protocol_script = ProtocolScript::new_unspendable(script);
    Ok(protocol_script)
}

pub fn verify_winternitz_signatures<T: AsRef<str>>(
    verifying_key: &PublicKey,
    public_keys: &Vec<(T, &WinternitzPublicKey)>,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    verify_winternitz_signatures_aux(verifying_key, public_keys, sign_mode, false, None)
}

pub fn verify_winternitz_signatures_aux<T: AsRef<str>>(
    verifying_key: &PublicKey,
    public_keys: &Vec<(T, &WinternitzPublicKey)>,
    sign_mode: SignMode,
    keep_message: bool,
    extra_check_script: Option<Vec<ScriptBuf>>,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*verifying_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        for (_,key) in public_keys {
            { ots_checksig(key, keep_message)? }
        }
        if keep_message {
            for (_,key) in public_keys {
                for _ in 0..key.message_size()? {
                    OP_FROMALTSTACK
                }
            }
        }
        if let Some(extra_script) = extra_check_script {
            { extra_script }
        }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, verifying_key, sign_mode);
    for (i, (name, key)) in public_keys.iter().enumerate() {
        protocol_script.add_key(
            name.as_ref(),
            key.derivation_index()?,
            KeyType::winternitz(key)?,
            i as u32,
        )?;
    }

    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));
    for (_, key) in public_keys {
        protocol_script.add_stack_item(StackItem::new_winternitz_sig(key)?);
    }

    Ok(protocol_script)
}

pub fn verify_lamport_signatures<T: AsRef<str>>(
    verifying_key: &PublicKey,
    public_keys: &Vec<(T, &LamportPublicKey)>,
    sign_mode: SignMode,
    extra_check_script: Option<Vec<ScriptBuf>>,
) -> Result<ProtocolScript, ScriptError> {
    let keep_message = extra_check_script.is_some();

    let script = script!(
        {XOnlyPublicKey::from(*verifying_key).serialize().to_vec()}
        OP_CHECKSIGVERIFY
        for (_,key) in public_keys {
            { ots_checklamport(key, keep_message)? }
        }
        if keep_message {
            for (_,key) in public_keys {
                for _ in 0..key.len() {
                    OP_FROMALTSTACK
                }
            }
        }
        if let Some(extra_script) = extra_check_script {
            { extra_script }
        }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, verifying_key, sign_mode);
    for (i, (name, key)) in public_keys.iter().enumerate() {
        protocol_script.add_key(
            name.as_ref(),
            key.derivation_index()
                .ok_or(LamportError::ExtraDataMissing(
                    "derivation_index".to_string(),
                ))?,
            KeyType::lamport(key)?,
            i as u32,
        )?;
    }

    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));
    for (_, key) in public_keys {
        for _ in 0..key.message_bit_length()? {
            protocol_script.add_stack_item(StackItem::new_lamport_sig());
        }
    }

    Ok(protocol_script)
}

pub fn ots_checklamport(
    public_key: &LamportPublicKey,
    keep_message: bool,
) -> Result<ScriptBuf, ScriptError> {
    let mut stack = StackTracker::new();

    for i in 0..public_key.len() {
        stack.define(1, format!("signature_{}", i).as_str());
    }

    lamport_checksig(&mut stack, public_key, keep_message)?;

    Ok(stack.get_script())
}

fn lamport_checksig(
    stack: &mut StackTracker,
    public_key: &LamportPublicKey,
    keep_message: bool,
) -> Result<(), ScriptError> {
    let (zeros, ones) = public_key.to_hashes_string();

    // Every bit needs both hashes. Pairing them without this check would silently leave bits unverified.
    if zeros.len() != ones.len() {
        return Err(ScriptError::MalformedOneTimeKey(format!(
            "Lamport key has {} hashes for 0s but {} for 1s",
            zeros.len(),
            ones.len()
        )));
    }

    const OTS_SIZE: u32 = 32;
    for (zero, one) in zeros.iter().zip(ones.iter()).rev() {
        stack.op_size();
        stack.number(OTS_SIZE);
        stack.op_equalverify();

        stack.op_sha256();
        stack.op_dup();

        stack.hexstr(zero);
        stack.op_equal();

        stack.op_swap();
        stack.hexstr(one);
        stack.op_equal();

        if keep_message {
            stack.op_dup();
            stack.to_altstack();
        }

        stack.op_boolor();
        stack.op_verify();
    }

    Ok(())
}

pub fn verify_winternitz_signature(
    verifying_key: &PublicKey,
    public_key: &WinternitzPublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*verifying_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        { ots_checksig(public_key, false)? }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, verifying_key, sign_mode);
    protocol_script.add_key(
        "value",
        public_key.derivation_index()?,
        KeyType::winternitz(public_key)?,
        0,
    )?;

    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(public_key)?);

    Ok(protocol_script)
}

pub fn verify_winternitz_signature_timelock(
    blocks: u16,
    verifying_key: &PublicKey,
    public_key_name: &str,
    public_key: &WinternitzPublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        // If blocks have passed since this transaction has been confirmed, the timelocked public key can spend the funds
        { blocks as u32 }
        OP_CSV
        OP_DROP
        { XOnlyPublicKey::from(*verifying_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        { ots_checksig(public_key, false)? }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, verifying_key, sign_mode);
    protocol_script.add_key(
        public_key_name,
        public_key.derivation_index()?,
        KeyType::winternitz(public_key)?,
        0,
    )?;

    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(public_key)?);

    Ok(protocol_script)
}

pub fn timelock(blocks: u16, timelock_key: &PublicKey, sign_mode: SignMode) -> ProtocolScript {
    let script = script!(
        // If blocks have passed since this transaction has been confirmed, the timelocked public key can spend the funds
        { blocks as u32 }
        OP_CSV
        OP_DROP
        { XOnlyPublicKey::from(*timelock_key).serialize().to_vec() }
        OP_CHECKSIG
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, timelock_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));

    protocol_script
}

pub fn op_return(data: Vec<u8>) -> ScriptBuf {
    script!(OP_RETURN { data }).compile()
}

// TODO aggregated_key must be an aggregated key and not a single public key
pub fn timelock_renew(aggregated_key: &PublicKey, sign_mode: SignMode) -> ProtocolScript {
    let script = script!(
        { XOnlyPublicKey::from(*aggregated_key).serialize().to_vec() }
        OP_CHECKSIG
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, aggregated_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));

    protocol_script
}

pub fn check_signature(public_key: &PublicKey, sign_mode: SignMode) -> ProtocolScript {
    let script = script!(
        { XOnlyPublicKey::from(*public_key).serialize().to_vec() }
        OP_CHECKSIG
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, public_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));

    protocol_script
}

pub fn check_aggregated_signature(
    aggregated_key: &PublicKey,
    sign_mode: SignMode,
) -> ProtocolScript {
    check_signature(aggregated_key, sign_mode)
}

pub fn kickoff(
    aggregated_key: &PublicKey,
    input_key: &WinternitzPublicKey,
    ending_state_key: &WinternitzPublicKey,
    ending_step_number_key: &WinternitzPublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*aggregated_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        { ots_checksig(input_key, false)? }
        { ots_checksig(ending_state_key, false)? }
        { ots_checksig(ending_step_number_key, false)? }
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, aggregated_key, sign_mode);
    protocol_script.add_key(
        "input",
        input_key.derivation_index()?,
        KeyType::winternitz(input_key)?,
        0,
    )?;
    protocol_script.add_key(
        "ending_state",
        ending_state_key.derivation_index()?,
        KeyType::winternitz(ending_state_key)?,
        1,
    )?;
    protocol_script.add_key(
        "ending_step_number",
        ending_step_number_key.derivation_index()?,
        KeyType::winternitz(ending_step_number_key)?,
        2,
    )?;

    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(input_key)?);
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(ending_state_key)?);
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(ending_step_number_key)?);

    Ok(protocol_script)
}

pub fn initial_stages(
    stage: usize,
    aggregated_key: &PublicKey,
    interval_keys: &[WinternitzPublicKey],
    selection_key: &WinternitzPublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*aggregated_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        for key in interval_keys {
            { ots_checksig(key, false)? }
        }
        { ots_checksig(selection_key, false)? }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, aggregated_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));

    for (index, key) in interval_keys.iter().enumerate() {
        protocol_script.add_key(
            format!("stage_{}_{}", stage, index).as_str(),
            key.derivation_index()?,
            KeyType::winternitz(key)?,
            index as u32,
        )?;

        protocol_script.add_stack_item(StackItem::new_winternitz_sig(key)?);
    }

    protocol_script.add_key(
        format!("selection_{}", stage).as_str(),
        selection_key.derivation_index()?,
        KeyType::winternitz(selection_key)?,
        interval_keys.len() as u32,
    )?;

    protocol_script.add_stack_item(StackItem::new_winternitz_sig(selection_key)?);

    Ok(protocol_script)
}

pub fn stage_from_3_and_upward(
    stage: usize,
    aggregated_key: &PublicKey,
    interval_keys: &[WinternitzPublicKey],
    key_previous_selection_bob: &WinternitzPublicKey,
    key_previous_selection_alice: &WinternitzPublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*aggregated_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        for key in interval_keys {
            { ots_checksig(key, false)? }
        }
        { ots_checksig(key_previous_selection_bob, false)? }
        { ots_checksig(key_previous_selection_alice, false)? }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, aggregated_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));

    for (index, key) in interval_keys.iter().enumerate() {
        protocol_script.add_key(
            format!("stage_{}_{}", stage, index).as_str(),
            key.derivation_index()?,
            KeyType::winternitz(key)?,
            index as u32,
        )?;

        protocol_script.add_stack_item(StackItem::new_winternitz_sig(key)?);
    }

    protocol_script.add_key(
        format!("selection_{}", stage).as_str(),
        key_previous_selection_bob.derivation_index()?,
        KeyType::winternitz(key_previous_selection_bob)?,
        interval_keys.len() as u32,
    )?;
    protocol_script.add_key(
        format!("selection_{}", stage).as_str(),
        key_previous_selection_alice.derivation_index()?,
        KeyType::winternitz(key_previous_selection_alice)?,
        interval_keys.len() as u32,
    )?;

    protocol_script.add_stack_item(StackItem::new_winternitz_sig(key_previous_selection_bob)?);
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(key_previous_selection_alice)?);

    Ok(protocol_script)
}

pub fn linked_message_challenge(
    aggregated_key: &PublicKey,
    xc_key: &WinternitzPublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*aggregated_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        { ots_checksig(xc_key, false)? }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, aggregated_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));

    protocol_script.add_key(
        "xc",
        xc_key.derivation_index()?,
        KeyType::winternitz(xc_key)?,
        0,
    )?;

    protocol_script.add_stack_item(StackItem::new_winternitz_sig(xc_key)?);

    Ok(protocol_script)
}

pub fn linked_message_response(
    aggregated_key: &PublicKey,
    xc_key: &WinternitzPublicKey,
    xp_key: &WinternitzPublicKey,
    yp_key: &WinternitzPublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*aggregated_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        { ots_checksig(xc_key, false)? }
        { ots_checksig(xp_key, false)? }
        { ots_checksig(yp_key, false)? }
        OP_PUSHNUM_1
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, aggregated_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));

    protocol_script.add_key(
        "xc",
        xc_key.derivation_index()?,
        KeyType::winternitz(xc_key)?,
        0,
    )?;
    protocol_script.add_key(
        "xp",
        xp_key.derivation_index()?,
        KeyType::winternitz(xp_key)?,
        1,
    )?;
    protocol_script.add_key(
        "yp",
        yp_key.derivation_index()?,
        KeyType::winternitz(yp_key)?,
        2,
    )?;

    protocol_script.add_stack_item(StackItem::new_winternitz_sig(xc_key)?);
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(xp_key)?);
    protocol_script.add_stack_item(StackItem::new_winternitz_sig(yp_key)?);

    Ok(protocol_script)
}

pub fn ots_checksig(
    public_key: &WinternitzPublicKey,
    keep_message: bool,
) -> Result<ScriptBuf, ScriptError> {
    let mut stack = StackTracker::new();

    for i in 0..public_key.total_len() {
        stack.define(1, format!("public_key_{}", i).as_str());
        stack.define(1, format!("hint_{}", i).as_str());
    }

    ots_checksig_internal(&mut stack, public_key, keep_message)
}

pub fn ots_checksig_internal(
    stack: &mut StackTracker,
    public_key: &WinternitzPublicKey,
    keep_message: bool,
) -> Result<ScriptBuf, ScriptError> {
    // TODO: Remove this check once get_winternitz_checksig_script supports SHA256
    if public_key.key_type() == WinternitzType::SHA256 {
        return Err(ScriptError::UnsupportedWinternitzTypeError);
    }

    let max = public_key.base() as u8;
    let message_size: u32 = public_key.message_size()? as u32;
    let bits_per_digit = public_key.bits_per_digit();
    let mut public_keys = public_key.to_hashes_string();

    public_keys.reverse();

    winternitz_checksig(
        stack,
        &public_keys,
        message_size,
        max,
        bits_per_digit as u8,
        keep_message,
    );

    Ok(stack.get_script())
}

/// Spendable with a signature of `pub_key` and the SHA256 preimage of `hashed_secret`.
/// The preimage can be at most [`MAX_SECRET_SIZE`] bytes long: without this check the script would
/// accept any preimage up to the 520 bytes stack element limit.
pub fn reveal_secret(
    hashed_secret: Vec<u8>,
    pub_key: &PublicKey,
    sign_mode: SignMode,
) -> ProtocolScript {
    let script = script!(
        OP_SIZE
        { MAX_SECRET_SIZE as u32 }
        OP_LESSTHANOREQUAL
        OP_VERIFY
        OP_SHA256
        { hashed_secret }
        OP_EQUALVERIFY
        { XOnlyPublicKey::from(*pub_key).serialize().to_vec() }
        OP_CHECKSIG
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, pub_key, sign_mode);

    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));
    protocol_script.add_stack_item(StackItem::Raw {
        size: MAX_SECRET_SIZE,
    });

    protocol_script
}

pub fn build_taproot_spend_info(
    secp: &Secp256k1<All>,
    internal_key: &UntweakedPublicKey,
    leaves: &[ProtocolScript],
) -> Result<TaprootSpendInfo, ScriptError> {
    let scripts_count = leaves.len();

    let mut tr_builder = TaprootBuilder::new();

    // For empty scripts finalize the tree
    if scripts_count == 0 {
        return tr_builder
            .finalize(secp, *internal_key)
            .map_err(|_| ScriptError::TapTreeFinalizeError);
    }

    // For a single script, add it at depth 0
    if scripts_count == 1 {
        tr_builder = tr_builder.add_leaf(0, leaves[0].get_script().clone())?;
        return tr_builder
            .finalize(secp, *internal_key)
            .map_err(|_| ScriptError::TapTreeFinalizeError);
    }

    // For multiple scripts, build a balanced tree
    //
    // Example tree structure for 7 scripts:
    //
    //           [Root]
    //          /      \
    //      [1-3]      [4-7]
    //     /     \     /    \
    //   [1-2]  [3]  [4-5] [6-7]
    //   /  \         /  \   /  \
    // [1] [2]     [4] [5] [6] [7]
    //
    // The algorithm calculates the minimum depth needed to hold all scripts
    // and then distributes the scripts between that depth and the next one
    // to maintain a balanced tree structure.

    // Calculate the minimum depth needed to hold all scripts
    let min_depth = (scripts_count as f32 - 1.0).log2().floor() as u8;
    // Calculate how many nodes go at the minimum depth vs minimum depth + 1
    let total_slots = 1 << (min_depth + 1); // 2^(min_depth + 1)
    let nodes_at_min_depth = total_slots - scripts_count;
    // Add leaves at minimum depth
    for leaf in &leaves[..nodes_at_min_depth] {
        tr_builder = tr_builder.add_leaf(min_depth, leaf.get_script().clone())?;
    }

    // Add remaining leaves at minimum depth + 1
    for leaf in &leaves[nodes_at_min_depth..scripts_count] {
        tr_builder = tr_builder.add_leaf(min_depth + 1, leaf.get_script().clone())?;
    }

    tr_builder
        .finalize(secp, *internal_key)
        .map_err(|_| ScriptError::TapTreeFinalizeError)
}

pub fn operator_hashed_slot_preimage(
    public_key: PublicKey,
    slot_preimage: Vec<u8>,
) -> ProtocolScript {
    let script = script!(
        { XOnlyPublicKey::from(public_key).serialize().to_vec() }
        OP_CHECKSIGVERIFY
        OP_SHA256
        { slot_preimage }
        OP_EQUAL
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, &public_key, SignMode::Single);

    protocol_script.add_stack_item(StackItem::SchnorrSig {
        non_default_sighash: true,
    });
    protocol_script.add_stack_item(StackItem::Raw { size: 32 });

    protocol_script
}

pub fn verify_signature(
    public_key: &PublicKey,
    sign_mode: SignMode,
) -> Result<ProtocolScript, ScriptError> {
    let script = script!(
        { XOnlyPublicKey::from(*public_key).serialize().to_vec() }
        OP_CHECKSIG
    )
    .compile();

    let mut protocol_script = ProtocolScript::new(script, public_key, sign_mode);
    protocol_script.add_stack_item(StackItem::new_schnorr_sig(true));
    Ok(protocol_script)
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        hashes::{sha256, Hash},
        hex::FromHex,
        opcodes::all::{OP_CHECKSIG, OP_CSV, OP_DROP, OP_RETURN},
        PublicKey, XOnlyPublicKey,
    };
    use key_manager::lamport::{Lamport, LamportType};
    use std::str::FromStr;

    use super::*;

    const AGGREGATED_SIGNATURE: &str = "aggregated_signature";
    const PUB_KEY: &str = "03c7805b5add3c9ae01d0998392295f09dbcf25d33677842e8ad0b29f51bbaeac2";

    fn get_script_buff() -> ScriptBuf {
        let aggregated_key = PublicKey::from_str(PUB_KEY);
        let script = script!(
            { aggregated_key.unwrap().to_bytes() }
            OP_CHECKSIG
        );

        script! {
            OP_IF
            OP_TRUE
            OP_ELSE
            {script}
            OP_ENDIF
        }
        .compile()
    }

    #[test]
    fn test_get_key_index() {
        let test_script: ScriptKey = ScriptKey::new("test_script", 10, KeyType::EcdsaKey, 20);

        assert_eq!(test_script.derivation_index(), 10);
        assert_eq!(test_script.key_position(), 20);
        assert_eq!(test_script.key_type(), KeyType::EcdsaKey);
    }

    #[test]
    fn test_protocol_script() {
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let verifying_key =
            PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");

        let mut script = ProtocolScript::new(get_script_buff(), &verifying_key, SignMode::Single);
        script
            .add_key(AGGREGATED_SIGNATURE, 1, KeyType::EcdsaKey, 0)
            .expect("Failed to add key");

        assert_eq!(
            script.get_key(AGGREGATED_SIGNATURE).unwrap().name,
            AGGREGATED_SIGNATURE
        );
        assert_eq!(
            script.get_key(AGGREGATED_SIGNATURE).unwrap().key_position(),
            0
        );
        assert_eq!(
            script
                .get_key(AGGREGATED_SIGNATURE)
                .unwrap()
                .derivation_index(),
            1
        );
        assert_eq!(
            script.get_key(AGGREGATED_SIGNATURE).unwrap().key_type(),
            KeyType::EcdsaKey
        );
    }

    #[test]
    fn test_script_with_multiple_keys() {
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let verifying_key =
            PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");

        let mut script = ProtocolScript::new(get_script_buff(), &verifying_key, SignMode::Single);
        script
            .add_key(AGGREGATED_SIGNATURE, 0, KeyType::EcdsaKey, 0)
            .expect("Failed to add key");
        script
            .add_key(AGGREGATED_SIGNATURE, 2, KeyType::EcdsaKey, 2)
            .expect("Failed to add key");
        script
            .add_key(AGGREGATED_SIGNATURE, 1, KeyType::EcdsaKey, 1)
            .expect("Failed to add key");
        let keys = script.get_keys();

        assert!(keys
            .windows(2)
            .all(|w| w[0].key_position() <= w[1].key_position()));
    }

    #[test]
    fn test_invalid_key_position() {
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let verifying_key =
            PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");

        let mut script = ProtocolScript::new(get_script_buff(), &verifying_key, SignMode::Single);
        script
            .add_key(AGGREGATED_SIGNATURE, 0, KeyType::EcdsaKey, 0)
            .unwrap();

        // Non-existent key
        assert!(script.get_key("non_existent_key").is_none());
    }

    #[test]
    fn test_script_key_type() {
        let ecdsa_key = ScriptKey::new("ecdsa_key", 1, KeyType::EcdsaKey, 0);
        let xonly_key = ScriptKey::new("xonly_key", 1, KeyType::XOnlyKey, 0);
        let winternitz_key = ScriptKey::new(
            "winternitz_key",
            1,
            KeyType::WinternitzKey {
                key_type: WinternitzType::HASH160,
                message_size: 10,
            },
            0,
        );

        assert_eq!(xonly_key.key_type(), KeyType::XOnlyKey);
        assert_eq!(ecdsa_key.key_type(), KeyType::EcdsaKey);
        assert_eq!(
            winternitz_key.key_type(),
            KeyType::WinternitzKey {
                key_type: WinternitzType::HASH160,
                message_size: 10,
            },
        );
        assert_ne!(winternitz_key.key_type(), ecdsa_key.key_type());
    }

    #[test]
    fn test_empty_protocol_script() {
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let verifying_key =
            PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");

        let script = ProtocolScript::new(get_script_buff(), &verifying_key, SignMode::Single);
        assert!(script.get_keys().is_empty());
    }

    #[test]
    fn test_empty_script_name() {
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let verifying_key =
            PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");

        let mut script = ProtocolScript::new(get_script_buff(), &verifying_key, SignMode::Single);
        assert!(script.add_key("", 1, KeyType::EcdsaKey, 0).is_err());
    }

    #[test]
    fn test_timelock_output_script() {
        // Arrange
        let blocks = 587;
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");

        // Act
        let script_timelock = timelock(blocks, &public_key, SignMode::Single);

        // Assert
        let instructions = script_timelock
            .get_script()
            .instructions()
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(instructions.len(), 5, "Script should have 5 instructions");
        assert_eq!(
            instructions[0].script_num(),
            Some(blocks as i64),
            "First instruction should be a number"
        );
        assert_eq!(
            instructions[1].opcode(),
            Some(OP_CSV),
            "Second instruction should be OP_CSV"
        );
        assert_eq!(
            instructions[2].opcode(),
            Some(OP_DROP),
            "Third instruction should be OP_DROP"
        );
        // First byte is the even byte, we skip it to get the x-only public key
        assert_eq!(
            instructions[3].push_bytes().unwrap().as_bytes(),
            &public_key.inner.serialize()[1..],
            "Fourth instruction should be the public key"
        );
        assert_eq!(
            instructions[4].opcode(),
            Some(OP_CHECKSIG),
            "Fifth instruction should be OP_CHECKSIG"
        );
        // Check the scriptPubKey hex is ok
        let script_timelock_bytes_hex = hex::encode(script_timelock.get_script().to_bytes());
        assert_eq!(
            script_timelock_bytes_hex,
            "024b02b27520c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fdac"
        );
    }

    #[test]
    fn test_reveal_secret_limits_preimage_size() {
        let public_key = PublicKey::from_str(PUB_KEY).unwrap();

        let reveals = |preimage: Vec<u8>, hashed_secret: Vec<u8>| {
            let reveal = reveal_secret(hashed_secret, &public_key, SignMode::Single);
            // Run everything but the signature check, which needs a transaction.
            let key_check = script!(
                { XOnlyPublicKey::from(public_key).serialize().to_vec() }
                OP_CHECKSIG
            )
            .compile();
            let hash_lock = reveal
                .get_script()
                .as_bytes()
                .strip_suffix(key_check.as_bytes())
                .expect("script should end with the signature check");

            let mut script = script!({ preimage }).compile().into_bytes();
            script.extend_from_slice(hash_lock);
            script.extend_from_slice(script!(OP_PUSHNUM_1).compile().as_bytes());
            execute_script(ScriptBuf::from_bytes(script)).success
        };
        let hash = |data: &[u8]| sha256::Hash::hash(data).to_byte_array().to_vec();

        for size in [10, MAX_SECRET_SIZE] {
            let secret = vec![0xab; size];
            let hashed = hash(&secret);
            assert!(reveals(secret, hashed), "{size} bytes should be accepted");
        }
        for size in [MAX_SECRET_SIZE + 1, 80, 520] {
            let secret = vec![0xab; size];
            let hashed = hash(&secret);
            assert!(!reveals(secret, hashed), "{size} bytes should be rejected");
        }
        // The right size is not enough
        assert!(!reveals(vec![0xab; 32], hash(&[0xcd; 32])));
    }

    #[test]
    fn test_op_return_output_script() {
        // Arrange
        let value: u64 = 587;
        let address = Vec::from_hex("7ac5496aee77c1ba1f0854206a26dda82a81d6d8").unwrap();
        let data = [&value.to_be_bytes(), address.as_slice()].concat();

        // Act
        let script_op_return = op_return(data.clone());

        // Assert
        let instructions = script_op_return
            .instructions()
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(instructions.len(), 2, "Script should have 2 instructions");
        assert_eq!(
            instructions[0].opcode(),
            Some(OP_RETURN),
            "First instruction should be OP_RETURN"
        );

        assert_eq!(
            instructions[1].push_bytes().unwrap().as_bytes(),
            &data,
            "Second instruction should be the data"
        );
        // Check the scriptPubKey hex is ok
        let script_bytes_hex = hex::encode(script_op_return.to_bytes());
        assert_eq!(
            script_bytes_hex,
            "6a1c000000000000024b7ac5496aee77c1ba1f0854206a26dda82a81d6d8"
        );
    }

    #[test]
    fn test_build_taproot_spend_info_no_scripts() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(&secp, &internal_key, &[])
            .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.merkle_root(), None);
    }

    #[test]
    fn test_build_taproot_spend_info_one_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[timelock(1, &public_key, SignMode::Single)],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_build_taproot_spend_info_two_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[
                timelock(1, &public_key, SignMode::Single),
                timelock(2, &public_key, SignMode::Single),
            ],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_build_taproot_spend_info_three_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[
                timelock(1, &public_key, SignMode::Single),
                timelock(2, &public_key, SignMode::Single),
                timelock(3, &public_key, SignMode::Single),
            ],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_build_taproot_spend_info_four_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[
                timelock(1, &public_key, SignMode::Single),
                timelock(2, &public_key, SignMode::Single),
                timelock(3, &public_key, SignMode::Single),
                timelock(4, &public_key, SignMode::Single),
            ],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_build_taproot_spend_info_five_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[
                timelock(1, &public_key, SignMode::Single),
                timelock(2, &public_key, SignMode::Single),
                timelock(3, &public_key, SignMode::Single),
                timelock(4, &public_key, SignMode::Single),
                timelock(5, &public_key, SignMode::Single),
            ],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_build_taproot_spend_info_six_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[
                timelock(1, &public_key, SignMode::Single),
                timelock(2, &public_key, SignMode::Single),
                timelock(3, &public_key, SignMode::Single),
                timelock(4, &public_key, SignMode::Single),
                timelock(5, &public_key, SignMode::Single),
                timelock(6, &public_key, SignMode::Single),
            ],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_build_taproot_spend_info_seven_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        //
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[
                timelock(1, &public_key, SignMode::Single),
                timelock(2, &public_key, SignMode::Single),
                timelock(3, &public_key, SignMode::Single),
                timelock(4, &public_key, SignMode::Single),
                timelock(5, &public_key, SignMode::Single),
                timelock(6, &public_key, SignMode::Single),
                timelock(7, &public_key, SignMode::Single),
            ],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_build_taproot_spend_info_ten_leaf() {
        // Arrange
        let secp = Secp256k1::new();
        let pubkey_bytes =
            hex::decode("02c6047f9441ed7d6d3045406e95c07cd85a6a6d4c90d35b8c6a568f07cfd511fd")
                .expect("Decoding failed");
        let public_key = PublicKey::from_slice(&pubkey_bytes).expect("Invalid public key format");
        let internal_key = XOnlyPublicKey::from(public_key);

        // Act
        let taproot_spend_info = build_taproot_spend_info(
            &secp,
            &internal_key,
            &[
                timelock(1, &public_key, SignMode::Single),
                timelock(2, &public_key, SignMode::Single),
                timelock(3, &public_key, SignMode::Single),
                timelock(4, &public_key, SignMode::Single),
                timelock(5, &public_key, SignMode::Single),
                timelock(6, &public_key, SignMode::Single),
                timelock(7, &public_key, SignMode::Single),
                timelock(8, &public_key, SignMode::Single),
                timelock(9, &public_key, SignMode::Single),
                timelock(10, &public_key, SignMode::Single),
            ],
        )
        .expect("Failed to build taproot spend info");

        // Assert
        assert_eq!(taproot_spend_info.internal_key(), internal_key);
    }

    #[test]
    fn test_lamport_valid_signature() {
        let lamport = Lamport::new();
        let master_secret = b"test_master_secret_12345678901234567890";
        let message_bit_length = 2;

        let private_key = lamport
            .generate_private_key(master_secret, LamportType::SHA256, message_bit_length, 0)
            .unwrap();

        let signature = lamport.sign_message(&[true, false], &private_key).unwrap();
        let public_key = LamportPublicKey::from(private_key).unwrap();

        let mut stack = StackTracker::new();

        for hash in signature.to_hashes().iter() {
            stack.hexstr(&hex::encode(hash));
        }

        lamport_checksig(&mut stack, &public_key, false).unwrap();
        stack.op_true();
        assert!(stack.run().success);
    }

    #[test]
    fn test_lamport_keep_message() {
        let lamport = Lamport::new();
        let master_secret = b"test_master_secret_12345678901234567890";
        let message_bit_length = 3;

        let private_key = lamport
            .generate_private_key(master_secret, LamportType::SHA256, message_bit_length, 0)
            .unwrap();

        let signature = lamport
            .sign_message(&[true, true, false], &private_key)
            .unwrap();
        let public_key = LamportPublicKey::from(private_key).unwrap();

        let mut stack = StackTracker::new();

        for hash in signature.to_hashes().iter() {
            stack.hexstr(&hex::encode(hash));
        }

        lamport_checksig(&mut stack, &public_key, true).unwrap();

        // We signed the message [true, true, false] so we expect [1, 1, 0] in the alt stack
        for i in [1, 1, 0] {
            stack.from_altstack();
            stack.number(i);
            stack.op_equalverify();
        }

        stack.op_true();

        assert!(stack.run().success);
    }

    #[test]
    fn test_lamport_invalid_signature() {
        let lamport = Lamport::new();
        let master_secret = b"test_master_secret_12345678901234567890";
        let message_bit_length = 1;

        let public_key = lamport
            .generate_public_key(master_secret, LamportType::SHA256, message_bit_length, 0)
            .unwrap();

        let mut stack = StackTracker::new();

        stack.hexstr("DEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEAD");

        lamport_checksig(&mut stack, &public_key, false).unwrap();

        stack.op_true();
        assert!(!stack.run().success);
    }
}

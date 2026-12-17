//! This module implements the contract protocol for a 2-of-2 multisig transaction

use crate::protocol::error::ProtocolError;

use bitcoin::{
    blockdata::transaction::{Transaction, TxOut},
    locktime::absolute::LockTime,
    opcodes::all::{OP_CHECKSIG, OP_CLTV, OP_DROP, OP_EQUALVERIFY, OP_SHA256, OP_SIZE},
    script::{self, Instruction, Script},
    secp256k1::{Secp256k1, SecretKey, XOnlyPublicKey},
    sighash::{Prevouts, SighashCache},
    taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo},
    Amount, PublicKey, ScriptBuf,
};

/// Length every hashlock preimage has. The hashlock leaf enforces it.
pub(crate) const PREIMAGE_LEN: usize = 32;

/// Hashlock leaf: `OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <hash> OP_EQUALVERIFY
/// <pubkey> OP_CHECKSIG`.
///
/// The size check matters: the party whose coin this leaf releases learns the
/// preimage only from this spend's witness, and stores and claims with exactly
/// [`PREIMAGE_LEN`] bytes. Without it, a claim with a preimage of any other
/// length hashing to `hash` would take this coin and hide the preimage.
pub(crate) fn create_hashlock_script(hash: &[u8; 32], pubkey: &XOnlyPublicKey) -> ScriptBuf {
    script::Builder::new()
        .push_opcode(OP_SIZE)
        .push_int(PREIMAGE_LEN as i64)
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(OP_SHA256)
        .push_slice(hash)
        .push_opcode(OP_EQUALVERIFY)
        .push_x_only_key(pubkey)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// The hashlock leaf earlier releases built, without the size check. Only
/// read, for contracts already on chain or stored; never offered or accepted.
pub(crate) fn create_unsized_hashlock_script(
    hash: &[u8; 32],
    pubkey: &XOnlyPublicKey,
) -> ScriptBuf {
    script::Builder::new()
        .push_opcode(OP_SHA256)
        .push_slice(hash)
        .push_opcode(OP_EQUALVERIFY)
        .push_x_only_key(pubkey)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// Splits a hashlock leaf into its hash and pubkey, if it is exactly the leaf
/// [`create_hashlock_script`] builds from them.
pub(crate) fn parse_hashlock_script(
    script: &Script,
) -> Result<([u8; 32], XOnlyPublicKey), ProtocolError> {
    parse_hashlock_leaf(script, false)
}

/// Like [`parse_hashlock_script`], but also reads the unsized leaf of earlier
/// releases. Only for contracts already stored or on chain.
pub(crate) fn parse_stored_hashlock_script(
    script: &Script,
) -> Result<([u8; 32], XOnlyPublicKey), ProtocolError> {
    parse_hashlock_leaf(script, true)
}

fn parse_hashlock_leaf(
    script: &Script,
    accept_unsized: bool,
) -> Result<([u8; 32], XOnlyPublicKey), ProtocolError> {
    // Both templates carry exactly two 32-byte pushes: the hash, then the key.
    // Rebuilding from them and comparing rejects anything else.
    let pushes = script
        .instructions()
        .filter_map(|i| match i {
            Ok(Instruction::PushBytes(b)) if b.len() == 32 => Some(b.as_bytes()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [hash_bytes, key_bytes] = pushes[..] else {
        return Err(ProtocolError::General("Invalid hashlock script format"));
    };
    let mut hash = [0u8; 32];
    hash.copy_from_slice(hash_bytes);
    let pubkey = XOnlyPublicKey::from_slice(key_bytes)
        .map_err(|_| ProtocolError::General("Invalid hashlock script pubkey"))?;
    if script == create_hashlock_script(&hash, &pubkey).as_script()
        || (accept_unsized && script == create_unsized_hashlock_script(&hash, &pubkey).as_script())
    {
        Ok((hash, pubkey))
    } else {
        Err(ProtocolError::General("Invalid hashlock script format"))
    }
}

/// Extract the hash from a hashlock script built by [`create_hashlock_script`].
pub(crate) fn extract_hash_from_hashlock(script: &ScriptBuf) -> Result<[u8; 32], ProtocolError> {
    Ok(parse_hashlock_script(script)?.0)
}

/// Check that a Taproot hashlock script contains the pubkey derived from
/// `tweakable_point + nonce * G`. Mirrors Legacy's `check_hashlock_has_pubkey`.
pub(crate) fn check_taproot_hashlock_has_pubkey(
    hashlock_script: &ScriptBuf,
    tweakable_point: &PublicKey,
    nonce: &SecretKey,
) -> Result<(), ProtocolError> {
    let expected = crate::protocol::contract::calculate_pubkey_from_nonce(tweakable_point, nonce)?;
    let (expected_xonly, _) = expected.inner.x_only_public_key();

    let (_, script_xonly) = parse_hashlock_script(hashlock_script)?;
    if script_xonly == expected_xonly {
        return Ok(());
    }

    Err(ProtocolError::General(
        "Taproot hashlock pubkey doesn't match nonce-derived key",
    ))
}

/// Attempts to extract the 32-byte preimage from a taproot script-path spending transaction.
///
// create_timelock_script
pub(crate) fn create_timelock_script(locktime: LockTime, pubkey: &XOnlyPublicKey) -> ScriptBuf {
    script::Builder::new()
        .push_lock_time(locktime)
        .push_opcode(OP_CLTV)
        .push_opcode(OP_DROP)
        .push_x_only_key(pubkey)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

pub(crate) fn create_taproot_script(
    hashlock_script: ScriptBuf,
    timelock_script: ScriptBuf,
    internal_pubkey: XOnlyPublicKey,
) -> Result<(ScriptBuf, TaprootSpendInfo), ProtocolError> {
    let secp = Secp256k1::new();
    let taproot_spendinfo = TaprootBuilder::new()
        .add_leaf(1, hashlock_script.clone())?
        .add_leaf(1, timelock_script.clone())?
        .finalize(&secp, internal_pubkey)?;
    let _hashlock_control_block =
        taproot_spendinfo.control_block(&(hashlock_script, LeafVersion::TapScript));
    let _timelock_control_block =
        taproot_spendinfo.control_block(&(timelock_script, LeafVersion::TapScript));
    Ok((
        ScriptBuf::new_p2tr(
            &secp,
            taproot_spendinfo.internal_key(),
            taproot_spendinfo.merkle_root(),
        ),
        taproot_spendinfo,
    ))
}

/// Calculate Taproot sighash for contract spending
pub(crate) fn calculate_contract_sighash(
    spending_tx: &Transaction,
    contract_amount: Amount,
    hashlock_script: &ScriptBuf,
    timelock_script: &ScriptBuf,
    internal_key: bitcoin::secp256k1::XOnlyPublicKey,
) -> Result<bitcoin::secp256k1::Message, ProtocolError> {
    // Reconstruct the Taproot script
    let (contract_script, _) = create_taproot_script(
        hashlock_script.clone(),
        timelock_script.clone(),
        internal_key,
    )?;

    // Create prevout for sighash calculation
    let prevout = TxOut {
        value: contract_amount,
        script_pubkey: contract_script,
    };
    let prevouts = vec![prevout];
    let prevouts_ref = Prevouts::All(&prevouts);

    // Calculate sighash
    let mut spending_tx_copy = spending_tx.clone();
    let mut sighasher = SighashCache::new(&mut spending_tx_copy);
    let sighash = sighasher.taproot_key_spend_signature_hash(
        0,
        &prevouts_ref,
        bitcoin::TapSighashType::Default,
    )?;

    Ok(bitcoin::secp256k1::Message::from(sighash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::opcodes::all::OP_PUSHBYTES_1;

    fn xonly(b: u8) -> XOnlyPublicKey {
        SecretKey::from_slice(&[b; 32])
            .unwrap()
            .x_only_public_key(&Secp256k1::new())
            .0
    }

    #[test]
    fn hashlock_leaf_requires_a_32_byte_preimage() {
        let script = create_hashlock_script(&[7; 32], &xonly(2));
        // OP_SIZE <32> OP_EQUALVERIFY before the hash check: a preimage of any
        // other length fails the leaf, so whoever claims reveals 32 bytes.
        assert_eq!(
            &script.as_bytes()[..4],
            &[
                OP_SIZE.to_u8(),
                OP_PUSHBYTES_1.to_u8(),
                PREIMAGE_LEN as u8,
                OP_EQUALVERIFY.to_u8()
            ]
        );
        assert_eq!(parse_hashlock_script(&script).unwrap(), ([7; 32], xonly(2)));
        assert_eq!(extract_hash_from_hashlock(&script).unwrap(), [7; 32]);
    }

    #[test]
    fn unsized_hashlock_leaf_is_only_read_from_storage() {
        let unsized_leaf = create_unsized_hashlock_script(&[7; 32], &xonly(2));
        assert!(parse_hashlock_script(&unsized_leaf).is_err());
        assert!(extract_hash_from_hashlock(&unsized_leaf).is_err());
        assert_eq!(
            parse_stored_hashlock_script(&unsized_leaf).unwrap(),
            ([7; 32], xonly(2))
        );
    }

    #[test]
    fn hashlock_parsers_reject_other_scripts() {
        let leaf = create_hashlock_script(&[7; 32], &xonly(2));
        let mut wrong_size = leaf.to_bytes();
        wrong_size[2] = 33;
        let mut extra = leaf.to_bytes();
        extra.push(OP_DROP.to_u8());
        for bad in [
            ScriptBuf::from_bytes(wrong_size),
            ScriptBuf::from_bytes(extra),
            ScriptBuf::new(),
        ] {
            assert!(parse_hashlock_script(&bad).is_err(), "{}", bad);
            assert!(parse_stored_hashlock_script(&bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn hashlock_pubkey_check_reads_the_sized_leaf() {
        let secp = Secp256k1::new();
        let tweakable = PublicKey::new(SecretKey::from_slice(&[3; 32]).unwrap().public_key(&secp));
        let nonce = SecretKey::from_slice(&[4; 32]).unwrap();
        let key = crate::protocol::contract::calculate_pubkey_from_nonce(&tweakable, &nonce)
            .unwrap()
            .inner
            .x_only_public_key()
            .0;
        let leaf = create_hashlock_script(&[7; 32], &key);
        assert!(check_taproot_hashlock_has_pubkey(&leaf, &tweakable, &nonce).is_ok());
        let unsized_leaf = create_unsized_hashlock_script(&[7; 32], &key);
        assert!(check_taproot_hashlock_has_pubkey(&unsized_leaf, &tweakable, &nonce).is_err());
    }
}

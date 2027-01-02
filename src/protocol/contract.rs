//! Definition of the OpenSwap Contract Transaction.
//!
//! This module includes most of the fundamental functions defining the openswap protocol.

use std::convert::TryInto;

use bitcoin::{
    absolute::LockTime,
    blockdata::{
        opcodes::{self, all},
        script::{Builder, Instruction, Script},
    },
    ecdsa::Signature,
    hashes::Hash,
    secp256k1::{
        rand::{rngs::OsRng, RngCore},
        Message, Secp256k1, SecretKey,
    },
    sighash::{EcdsaSighashType, SighashCache},
    transaction::Version,
    Amount, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};

pub(crate) use bitcoin::hashes::hash160::Hash as Hash160;

use crate::utill::{fee_at_rate_sats, redeemscript_to_scriptpubkey};

use super::{
    error::ProtocolError,
    legacy_messages::{FundingTxInfo, ProofOfFunding},
};

// relatively simple handling of miner fees for now, each funding transaction is considered
// to have the same size, and taker will pay all the maker's miner fees based on that
// taker will choose what fee rate they will use, and how many funding transactions they want
// the makers to create
// this doesn't take into account the different sizes of single-sig, 2of2 multisig or htlc contracts
// but all those complications will go away when we move to ecdsa2p and scriptless scripts
// so there's no point adding complications for something that we'll hopefully get rid of soon
// this size here is for a tx with 2 p2wpkh outputs, 3 singlesig inputs and 1 2of2 multisig input
// if the Maker can get stuff confirmed cheaper than this then they can keep that money
// if the Maker ends up paying more then that's their problem
// we could avoid this guessing by adding one more round trip to the protocol where the Maker
// calculates exactly how big the transactions will be and then taker knows exactly the miner fee
// to pay for

const MIN_HASHV_LEN: usize = 25;

// Used in read_pubkeys_from_multisig_redeemscript() function.
const PUBKEY_LENGTH: usize = 33;
const PUBKEY1_OFFSET: usize = 2;
const PUBKEY2_OFFSET: usize = PUBKEY1_OFFSET + PUBKEY_LENGTH + 1;

/// Calculate the coin swap fee based on various parameters.
/// swap_amount in sats, refund_locktime in blocks.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn calculate_swap_fee(
    // Should we consider value in Amount?
    swap_amount: u64,
    refund_locktime: u16,
    base_fee: u64,
    amt_rel_fee_pct: f64,
    time_rel_fee_pct: f64,
) -> u64 {
    // swap_amount as f64 * refund_locktime as f64 -> can  overflow inside f64?
    let total_fee = base_fee as f64
        + (swap_amount as f64 * amt_rel_fee_pct) / 1_00.00
        + (swap_amount as f64 * refund_locktime as f64 * time_rel_fee_pct) / 1_00.00;

    total_fee.ceil() as u64
}

/// Apply two signatures to a 2-of-2 multisig spend.
pub(crate) fn apply_two_signatures_to_2of2_multisig_spend(
    key1: &PublicKey,
    key2: &PublicKey,
    sig1: &Signature,
    sig2: &Signature,
    input: &mut TxIn,
    redeemscript: &Script,
) {
    let (sig_first, sig_second) = if key1.inner.serialize()[..] < key2.inner.serialize()[..] {
        (sig1, sig2)
    } else {
        (sig2, sig1)
    };

    input.witness.push(Vec::new()); //first is multisig dummy
    input.witness.push(sig_first.to_vec());
    input.witness.push(sig_second.to_vec());
    input.witness.push(redeemscript.to_bytes());
}

/// Create a multisig redeem script for a 2-of-2 setup.
pub(crate) fn create_multisig_redeemscript(key1: &PublicKey, key2: &PublicKey) -> ScriptBuf {
    let builder = Builder::new().push_opcode(all::OP_PUSHNUM_2);
    (if key1.inner.serialize()[..] < key2.inner.serialize()[..] {
        builder.push_key(key1).push_key(key2)
    } else {
        builder.push_key(key2).push_key(key1)
    })
    .push_opcode(all::OP_PUSHNUM_2)
    .push_opcode(all::OP_CHECKMULTISIG)
    .into_script()
}

/// Derive the maker's public key and nonce from a tweakable point.
pub(crate) fn derive_maker_pubkey_and_nonce(
    tweakable_point: &PublicKey,
) -> Result<(PublicKey, SecretKey), ProtocolError> {
    let mut nonce_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = SecretKey::from_slice(&nonce_bytes)?;
    let maker_pubkey = calculate_pubkey_from_nonce(tweakable_point, &nonce)?;
    Ok((maker_pubkey, nonce))
}

/// Calculate the public key from a tweakable point and a nonce.
pub(crate) fn calculate_pubkey_from_nonce(
    tweakable_point: &PublicKey,
    nonce: &SecretKey,
) -> Result<PublicKey, ProtocolError> {
    let secp = Secp256k1::new();

    let nonce_point = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, nonce);
    Ok(PublicKey {
        compressed: true,
        inner: tweakable_point.inner.combine(&nonce_point)?,
    })
}

/// Find the index of the funding output in the funding transaction.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn find_funding_output_index(
    funding_tx_info: &FundingTxInfo,
) -> Result<u32, ProtocolError> {
    let multisig_spk = redeemscript_to_scriptpubkey(&funding_tx_info.multisig_redeemscript)?;
    funding_tx_info
        .funding_tx
        .output
        .iter()
        .position(|o| o.script_pubkey == multisig_spk)
        .map(|index| index as u32)
        .ok_or(ProtocolError::General(
            "Funding output doesn't match with multisig redeem script",
        ))
}

/// Check that a peer's redeem script is the canonical 2-of-2 multisig: two
/// distinct, valid keys in sorted order. Later steps rebuild the script from the
/// keys alone, so any other form would leave us signing for the wrong script.
pub(crate) fn check_reedemscript_is_multisig(redeemscript: &Script) -> Result<(), ProtocolError> {
    //pattern match to check redeemscript is really a 2of2 multisig
    let mut ms_rs_bytes = redeemscript.to_bytes();
    const PUB_PLACEHOLDER: [u8; 33] = [0x02; 33];
    let pubkey_placeholder = PublicKey::from_slice(&PUB_PLACEHOLDER)?;
    let template_ms_rs =
        create_multisig_redeemscript(&pubkey_placeholder, &pubkey_placeholder).into_bytes();
    if ms_rs_bytes.len() != template_ms_rs.len() {
        return Err(ProtocolError::General("Wrong multisig_redeemscript length"));
    }
    ms_rs_bytes.splice(2..35, PUB_PLACEHOLDER.iter().cloned());
    ms_rs_bytes.splice(36..69, PUB_PLACEHOLDER.iter().cloned());
    if ms_rs_bytes != template_ms_rs {
        return Err(ProtocolError::General(
            "Redeemscript not matching multisig template",
        ));
    }

    let (pubkey1, pubkey2) = read_pubkeys_from_multisig_redeemscript(redeemscript)?;
    if pubkey1 == pubkey2 {
        return Err(ProtocolError::General(
            "Multisig redeemscript repeats one pubkey",
        ));
    }
    if redeemscript != create_multisig_redeemscript(&pubkey1, &pubkey2).as_script() {
        return Err(ProtocolError::General(
            "Multisig redeemscript pubkeys are not in canonical order",
        ));
    }
    Ok(())
}

/// Check if the given multisig redeem script contains the provided public key.
pub(crate) fn check_multisig_has_pubkey(
    redeemscript: &Script,
    tweakable_point: &PublicKey,
    nonce: &SecretKey,
) -> Result<(), ProtocolError> {
    let (pubkey1, pubkey2) = read_pubkeys_from_multisig_redeemscript(redeemscript)?;
    let my_pubkey = calculate_pubkey_from_nonce(tweakable_point, nonce)?;
    if pubkey1 != my_pubkey && pubkey2 != my_pubkey {
        Err(ProtocolError::General(
            "Wrong pubkeys in multisig_redeemscript",
        ))
    } else {
        Ok(())
    }
}

/// Check if the given hashlock redeem script contains the provided public key and nonce.
pub(crate) fn check_hashlock_has_pubkey(
    contract_redeemscript: &Script,
    tweakable_point: &PublicKey,
    nonce: &SecretKey,
) -> Result<(), ProtocolError> {
    let contract_hashlock_pubkey = read_hashlock_pubkey_from_contract(contract_redeemscript)?;
    let derived_hashlock_pubkey = calculate_pubkey_from_nonce(tweakable_point, nonce)?;
    if contract_hashlock_pubkey != derived_hashlock_pubkey {
        Err(ProtocolError::General(
            "Contract hashlock pubkey doesn't match with key derived from nonce",
        ))
    } else {
        Ok(())
    }
}

/// Create a contract redeem script for a openswap transaction.
#[rustfmt::skip]
pub(crate) fn create_contract_redeemscript(
    pub_hashlock: &PublicKey,
    pub_timelock: &PublicKey,
    hashvalue: &Hash160,
    locktime: &u16,
) -> ScriptBuf {
    //avoid the malleability from OP_IF attack, see:
    //https://lists.linuxfoundation.org/pipermail/lightning-dev/2016-September/000605.html
    //the attack here is that OP_IF accepts anything nonzero as true, so someone
    // could replace the argument with something much bigger, which would
    // reduce the tx fee rate, the solution is to only use OP_IF after OP_EQUAL

    //avoid the oversize preimage attack
    //https://lists.linuxfoundation.org/pipermail/lightning-dev/2016-May/000529.html
    //one solution is adding `OP_SIZE 32 OP_EQUALVERIFY`
    // but then you force the locktime case to waste 32 bytes of witness
    //so we use this script which requires size zero for the locktime branch

    //we also want the hashlock case to be locked with 1 OP_CSV
    //which disables CPFP and therefore avoids transaction pinning
    //see https://bitcoinops.org/en/topics/transaction-pinning/

    /*
    opcodes                  | stack after execution
                             |
                             | <sig> <preimage>
    OP_SIZE                  | <sig> <preimage> <size>
    OP_SWAP                  | <sig> <size> <preimage>
    OP_HASH160               | <sig> <size> <hash>
    H(X)                     | <sig> <size> <hash> H(X)
    OP_EQUAL                 | <sig> <size> 1|0
    OP_IF                    |
        pub_hashlock         | <sig> <size> <pub>
        32                   | <sig> <size> <pub> 32
        0                   | <sig> <size> <pub> 32 0
    OP_ELSE                  |
        pub_timelock         | <sig> <size> <pub>
        0                    | <sig> <size> <pub> 0
        locktime             | <sig> <size> <pub> 0 <locktime>
    OP_ENDIF                 |
    OP_CHECKSEQUENCEVERIFY   | <sig> <size> <pub> (32|0) (1|<locktime>)
    OP_DROP                  | <sig> <size> <pub> (32|0)
    OP_ROT                   | <sig> <pub> (32|0) <size>
    OP_EQUALVERIFY           | <sig> <pub>
    OP_CHECKSIG              | true|false
    */

    //spent with witnesses:
    //hashlock case:
    //<hashlock_signature> <preimage len 32>
    //timelock case:
    //<timelock_signature> <empty_vector>

    Builder::new()
        .push_opcode(opcodes::all::OP_SIZE)
        .push_opcode(opcodes::all::OP_SWAP)
        .push_opcode(opcodes::all::OP_HASH160)
        .push_slice(hashvalue.to_byte_array())
        .push_opcode(opcodes::all::OP_EQUAL)
        .push_opcode(opcodes::all::OP_IF)
            .push_key(pub_hashlock)
            .push_int(32)
            .push_int(0)
        .push_opcode(opcodes::all::OP_ELSE)
            .push_key(pub_timelock)
            .push_int(0)
            .push_int(*locktime as i64)
        .push_opcode(opcodes::all::OP_ENDIF)
        .push_opcode(opcodes::all::OP_CSV)
        .push_opcode(opcodes::all::OP_DROP)
        .push_opcode(opcodes::all::OP_ROT)
        .push_opcode(opcodes::all::OP_EQUALVERIFY)
        .push_opcode(opcodes::all::OP_CHECKSIG)
        .into_script()
}

/// Create the on-chain HTLC redeem script for a Lightning **swap-out**.
///
/// Unlike [`create_contract_redeemscript`], the claim branch needs two
/// secrets: the swap preimage `P` *and* a maker authorization secret `S`.
///
/// # Why the second secret exists
///
/// In a swap-out the maker's only compensation is the held Lightning payment,
/// which it can settle solely by reading `P` off the taker's on-chain claim.
/// A Lightning hold expires; a script branch cannot. Bitcoin script can delay
/// a branch (`OP_CHECKSEQUENCEVERIFY`) but has no way to *expire* one, so a
/// claim branch gated on `P` alone stays spendable forever. If the maker's
/// funding confirms after the hold has failed back, the taker keeps the
/// Lightning refund and can still take the on-chain output: the maker loses
/// the swap amount.
///
/// Requiring `S` moves that decision to the maker. It publishes `S` only once
/// funding has confirmed and the hold outlasts the refund window, so late
/// funding can no longer produce a claimable output. `S` does not bound the
/// claim in time either: once published, the claim stays open until the
/// maker's refund is final, which is why the hold is sized past that point
/// (see `crate::lightning::swap_out::hold_cltv_delta`). A maker that
/// never publishes `S` costs itself the funding fees and nothing else: the
/// taker's Lightning payment simply fails back, and the maker refunds through
/// the timelock branch.
///
/// # Script
///
/// ```text
/// opcodes                  | stack after execution
///                          |
///                          | <sig> <preimage> <auth>
/// OP_HASH160               | <sig> <preimage> <hash>
/// H(S)                     | <sig> <preimage> <hash> H(S)
/// OP_EQUAL                 | <sig> <preimage> 1|0
/// OP_IF                    |
///     OP_SIZE              | <sig> <preimage> <size>
///     32                   | <sig> <preimage> <size> 32
///     OP_EQUALVERIFY       | <sig> <preimage>
///     OP_HASH160           | <sig> <hash>
///     H(P)                 | <sig> <hash> H(P)
///     OP_EQUALVERIFY       | <sig>
///     pub_hashlock         | <sig> <pub>
/// OP_ELSE                  |
///     locktime             | <sig> <locktime>
///     OP_CSV               | <sig> <locktime>
///     OP_DROP              | <sig>
///     pub_timelock         | <sig> <pub>
/// OP_ENDIF                 |
/// OP_CHECKSIG              | true|false
/// ```
///
/// Spent with witnesses:
/// - claim:  `<hashlock_sig> <preimage (32)> <auth secret>`
/// - refund: `<timelock_sig> <empty vector>`
///
/// The refund witness is unchanged from [`create_contract_redeemscript`]: an
/// empty vector hashes to something other than `H(S)`, so it selects the
/// timelock branch without needing a separate selector item.
///
/// `OP_SIZE 32 OP_EQUALVERIFY` guards the oversize-preimage attack on the
/// claim branch only, so the refund branch still wastes no witness bytes. The
/// branch is chosen by hashing, never by `OP_IF` on caller-supplied data, so
/// the malleability-from-`OP_IF` attack does not apply.
#[cfg(feature = "lightning-core")]
#[rustfmt::skip]
pub(crate) fn create_ln_swapout_redeemscript(
    pub_hashlock: &PublicKey,
    pub_timelock: &PublicKey,
    hashvalue: &Hash160,
    auth_hashvalue: &Hash160,
    locktime: &u16,
) -> ScriptBuf {
    Builder::new()
        .push_opcode(opcodes::all::OP_HASH160)
        .push_slice(auth_hashvalue.to_byte_array())
        .push_opcode(opcodes::all::OP_EQUAL)
        .push_opcode(opcodes::all::OP_IF)
            .push_opcode(opcodes::all::OP_SIZE)
            .push_int(32)
            .push_opcode(opcodes::all::OP_EQUALVERIFY)
            .push_opcode(opcodes::all::OP_HASH160)
            .push_slice(hashvalue.to_byte_array())
            .push_opcode(opcodes::all::OP_EQUALVERIFY)
            .push_key(pub_hashlock)
        .push_opcode(opcodes::all::OP_ELSE)
            .push_int(*locktime as i64)
            .push_opcode(opcodes::all::OP_CSV)
            .push_opcode(opcodes::all::OP_DROP)
            .push_key(pub_timelock)
        .push_opcode(opcodes::all::OP_ENDIF)
        .push_opcode(opcodes::all::OP_CHECKSIG)
        .into_script()
}

/// Whether `redeemscript` has the shape `create_ln_swapout_redeemscript`
/// builds: a claim branch that needs the maker's authorization secret as
/// well as the preimage. It opens `OP_HASH160 <20 bytes> OP_EQUAL`; the
/// older preimage-only contract opens `OP_SIZE OP_SWAP`.
///
/// Records do not say which construction their swap used, and a claim
/// built for the wrong one is rejected by consensus after the preimage has
/// already been handed to the backend, so callers check the script itself.
///
/// Not gated on `lightning`: the wallet store derives its requirements from
/// it in every build.
pub(crate) fn ln_swapout_claim_needs_auth(redeemscript: &Script) -> bool {
    let mut instructions = redeemscript.instructions();
    matches!(
        (instructions.next(), instructions.next(), instructions.next()),
        (
            Some(Ok(Instruction::Op(first))),
            Some(Ok(Instruction::PushBytes(hash))),
            Some(Ok(Instruction::Op(third))),
        ) if first == opcodes::all::OP_HASH160
            && hash.len() == 20
            && third == opcodes::all::OP_EQUAL
    )
}

/// Read the hash value from a contract redeem script.
pub(crate) fn read_hashvalue_from_contract(
    redeemscript: &Script,
) -> Result<Hash160, ProtocolError> {
    if redeemscript.to_bytes().len() < MIN_HASHV_LEN {
        return Err(ProtocolError::General("Contract redeemscript too short!"));
    }
    let mut instrs = redeemscript.instructions().skip(2);
    let Instruction::Op(opcodes::all::OP_HASH160) = instrs
        .next()
        .ok_or(ProtocolError::General("contract redeemscript too short"))??
    else {
        return Err(ProtocolError::General("Hash is not present!"));
    };
    let Instruction::PushBytes(hash_b) = instrs
        .next()
        .ok_or(ProtocolError::General("contract redeemscript too short"))??
    else {
        return Err(ProtocolError::General("Invalid script!"));
    };

    Ok(Hash160::from_slice(hash_b.as_bytes())?)
}

/// Check that all the contract redeemscripts involve the same hashvalue.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn check_hashvalues_are_equal(
    message: &ProofOfFunding,
) -> Result<Hash160, ProtocolError> {
    let hashvalues = message
        .confirmed_funding_txes
        .iter()
        .map(|funding_info| read_hashvalue_from_contract(&funding_info.contract_redeemscript))
        .collect::<Result<Vec<_>, ProtocolError>>()?;

    if !hashvalues.iter().all(|value| value == &hashvalues[0]) {
        return Err(ProtocolError::General(
            "Contract redeemscript doesn't have equal hashvalues",
        ));
    }

    Ok(hashvalues[0])
}

/// Read the locktime from a contract redeem script.
pub(crate) fn read_contract_locktime(redeemscript: &Script) -> Result<u16, ProtocolError> {
    match redeemscript
        .instructions()
        .nth(12)
        .ok_or(ProtocolError::General("contract redeemscript too short"))??
    {
        Instruction::PushBytes(locktime_bytes) => match locktime_bytes.len() {
            1 => Ok(locktime_bytes[0] as u16),
            2 | 3 => {
                let (int_bytes, rest) = locktime_bytes
                    .as_bytes()
                    .split_at(std::mem::size_of::<u16>());
                if rest.iter().any(|&b| b != 0) {
                    return Err(ProtocolError::General(
                        "Can't read locktime value from contract redeemscript",
                    ));
                }
                Ok(u16::from_le_bytes(int_bytes.try_into().map_err(|_| {
                    ProtocolError::General("Can't read locktime value from contract redeemscript")
                })?))
            }
            _ => Err(ProtocolError::General(
                "Can't read locktime value from contract redeemscript",
            )),
        },
        Instruction::Op(opcode) => {
            if let opcodes::Class::PushNum(n) = opcode.classify(opcodes::ClassifyContext::Legacy) {
                Ok(n.try_into().map_err(|_| {
                    ProtocolError::General("Can't read locktime value from contract redeemscript")
                })?)
            } else {
                Err(ProtocolError::General(
                    "Can't read locktime value from contract redeemscript",
                ))
            }
        }
    }
}

/// Read the hashlock pubkey from a contract redeem script.
pub(crate) fn read_hashlock_pubkey_from_contract(
    redeemscript: &Script,
) -> Result<PublicKey, ProtocolError> {
    if redeemscript.to_bytes().len() < 61 {
        return Err(ProtocolError::General("Contract redeemscript too short"));
    }
    Ok(PublicKey::from_slice(&redeemscript.to_bytes()[27..60])?)
}

/// Read the timelock pubkey from a contract redeem script. It must be compressed:
/// nodes do not relay a segwit spend with any other key, so a refund would stall.
pub(crate) fn read_timelock_pubkey_from_contract(
    redeemscript: &Script,
) -> Result<PublicKey, ProtocolError> {
    match redeemscript
        .instructions()
        .nth(10)
        .ok_or(ProtocolError::General("contract redeemscript too short"))??
    {
        Instruction::PushBytes(pubkey_bytes) => {
            let pubkey = PublicKey::from_slice(pubkey_bytes.as_bytes())?;
            if !pubkey.compressed {
                return Err(ProtocolError::General(
                    "Contract timelock pubkey must be compressed",
                ));
            }
            Ok(pubkey)
        }
        Instruction::Op(_) => Err(ProtocolError::General(
            "Contract redeemscript has no timelock pubkey",
        )),
    }
}

/// Check that a contract redeem script is exactly the contract
/// [`create_contract_redeemscript`] builds from the fields read out of it.
///
/// The readers above take each field from a fixed position, so a script that
/// only puts the right bytes there passes them all while spending some other
/// way. Rebuilding from those fields and comparing closes that.
pub(crate) fn check_contract_redeemscript_template(
    redeemscript: &Script,
) -> Result<(), ProtocolError> {
    let expected = create_contract_redeemscript(
        &read_hashlock_pubkey_from_contract(redeemscript)?,
        &read_timelock_pubkey_from_contract(redeemscript)?,
        &read_hashvalue_from_contract(redeemscript)?,
        &read_contract_locktime(redeemscript)?,
    );
    if redeemscript != expected.as_script() {
        return Err(ProtocolError::General(
            "Contract redeemscript is not the expected contract template",
        ));
    }
    Ok(())
}

/// Read the pubkeys from a multisig redeem script.
pub(crate) fn read_pubkeys_from_multisig_redeemscript(
    redeemscript: &Script,
) -> Result<(PublicKey, PublicKey), ProtocolError> {
    let ms_rs_bytes = redeemscript.to_bytes();
    if ms_rs_bytes.len() < PUBKEY2_OFFSET + PUBKEY_LENGTH {
        return Err(ProtocolError::General("Multisig redeemscript too short"));
    }
    let pubkey1 =
        PublicKey::from_slice(&ms_rs_bytes[PUBKEY1_OFFSET..PUBKEY1_OFFSET + PUBKEY_LENGTH])?;
    let pubkey2 =
        PublicKey::from_slice(&ms_rs_bytes[PUBKEY2_OFFSET..PUBKEY2_OFFSET + PUBKEY_LENGTH])?;
    Ok((pubkey1, pubkey2))
}

/// Virtual size charged for a legacy contract transaction.
pub(crate) const CONTRACT_TX_VSIZE: u64 = 150;

/// Create a Contract Transaction for the "Sender" side of OpenSwap.
/// The Sender gets the coins back via timelock.
/// Receiver gets the coins via hashlock.
pub(crate) fn create_senders_contract_tx(
    input: OutPoint,
    input_value: Amount,
    contract_redeemscript: &ScriptBuf,
    fee_rate: f64,
) -> Result<Transaction, ProtocolError> {
    // The taker is charged at this negotiated rate, so the tx is built at it.
    // A rate that cannot be priced is an error, never a reason to fall back.
    let fee_amount = fee_at_rate_sats(CONTRACT_TX_VSIZE, fee_rate).ok_or(
        ProtocolError::General("Contract tx fee rate cannot be priced"),
    )?;
    // `input_value` is peer-derived; a dust funding output would panic the
    // handler thread, so fail the swap instead.
    let contract_value = input_value
        .checked_sub(Amount::from_sat(fee_amount))
        .ok_or(ProtocolError::General(
            "Funding output below contract tx fee",
        ))?;
    let script_pubkey = redeemscript_to_scriptpubkey(contract_redeemscript)?;
    // A dust contract output never relays: the recovery broadcast fails and
    // the locked funding sits unclaimed. Refuse the swap instead.
    if contract_value < script_pubkey.minimal_non_dust() {
        return Err(ProtocolError::General(
            "Contract output below the dust threshold",
        ));
    }

    Ok(Transaction {
        input: vec![TxIn {
            previous_output: input,
            sequence: Sequence::ZERO,
            witness: Witness::new(),
            script_sig: ScriptBuf::new(),
        }],
        output: vec![TxOut {
            script_pubkey,
            value: contract_value,
        }],
        lock_time: LockTime::ZERO,
        version: Version::TWO,
    })
}

/// Create the receiver's contract transaction.
pub(crate) fn create_receivers_contract_tx(
    input: OutPoint,
    input_value: Amount,
    contract_redeemscript: &ScriptBuf,
    fee_rate: f64,
) -> Result<Transaction, ProtocolError> {
    // exactly the same thing as senders contract for now, until collateral
    // inputs are implemented
    create_senders_contract_tx(input, input_value, contract_redeemscript, fee_rate)
}

/// Check if a contract output is valid. The hash of an empty preimage is refused:
/// the refund passes an empty item to pick the timelock branch, which would then
/// match the hashlock instead and leave the refund unspendable.
pub(crate) fn is_contract_out_valid(
    contract_output: &TxOut,
    hashlock_pubkey: &PublicKey,
    timelock_pubkey: &PublicKey,
    hashvalue: &Hash160,
    locktime: &u16,
    minimum_locktime: &u16,
) -> Result<(), ProtocolError> {
    if minimum_locktime > locktime {
        return Err(ProtocolError::General("Locktime too short"));
    }
    if *hashvalue == Hash160::hash(&[]) {
        return Err(ProtocolError::General(
            "Contract hashvalue is the hash of an empty preimage",
        ));
    }
    if !timelock_pubkey.compressed {
        return Err(ProtocolError::General(
            "Contract timelock pubkey must be compressed",
        ));
    }

    let redeemscript_from_request =
        create_contract_redeemscript(hashlock_pubkey, timelock_pubkey, hashvalue, locktime);
    let contract_spk_from_request = redeemscript_to_scriptpubkey(&redeemscript_from_request)?;
    if contract_output.script_pubkey != contract_spk_from_request {
        return Err(ProtocolError::General(
            "Given transaction does not pay to requested contract",
        ));
    }
    Ok(())
}

/// Validate a contract transaction.
pub(crate) fn validate_contract_tx(
    receivers_contract_tx: &Transaction,
    funding_outpoint: Option<&OutPoint>,
    contract_redeemscript: &ScriptBuf,
) -> Result<(), ProtocolError> {
    if receivers_contract_tx.input.len() != 1 || receivers_contract_tx.output.len() != 1 {
        return Err(ProtocolError::General(
            "Invalid number of inputs or outputs",
        ));
    }

    if let Some(op) = funding_outpoint {
        if receivers_contract_tx.input[0].previous_output != *op {
            return Err(ProtocolError::General("Not spending the funding outpoint"));
        }
    }

    if receivers_contract_tx.output[0].script_pubkey
        != redeemscript_to_scriptpubkey(contract_redeemscript)?
    {
        return Err(ProtocolError::General("Doesn't pay to requested contract"));
    }
    Ok(())
}

/// Sign a contract transaction.
pub(crate) fn sign_contract_tx(
    contract_tx: &Transaction,
    multisig_redeemscript: &Script,
    funding_amount: Amount,
    privkey: &SecretKey,
) -> Result<Signature, ProtocolError> {
    let input_index = 0;
    let sighash = Message::from_digest_slice(
        &SighashCache::new(contract_tx).p2wsh_signature_hash(
            input_index,
            multisig_redeemscript,
            funding_amount,
            EcdsaSighashType::All,
        )?[..],
    )?;
    let secp = Secp256k1::new();
    let sig = secp.sign_ecdsa_low_r(&sighash, privkey);
    Ok(Signature {
        signature: sig,
        sighash_type: EcdsaSighashType::All,
    })
}

/// Verify a signature on a contract transaction. Only `SIGHASH_ALL` is accepted:
/// the flag goes into the witness, so with any other one a signature that passes
/// here would still fail on chain.
pub(crate) fn verify_contract_tx_sig(
    contract_tx: &Transaction,
    multisig_redeemscript: &Script,
    funding_amount: Amount,
    pubkey: &PublicKey,
    sig: &Signature,
) -> Result<(), ProtocolError> {
    if sig.sighash_type != EcdsaSighashType::All {
        return Err(ProtocolError::General(
            "Contract signature is not SIGHASH_ALL",
        ));
    }
    let input_index = 0;
    let sighash = Message::from_digest_slice(
        &SighashCache::new(contract_tx).p2wsh_signature_hash(
            input_index,
            multisig_redeemscript,
            funding_amount,
            EcdsaSighashType::All,
        )?[..],
    )?;
    let secp = Secp256k1::new();
    Ok(secp.verify_ecdsa(&sighash, &sig.signature, &pubkey.inner)?)
}

/// Sum amounts a peer claims, rejecting any above the 21M cap first. The txs they
/// come from are not consensus-capped, so an unchecked sum can overflow and panic.
/// The error carries the offending amount.
pub(crate) fn sum_claimed_amounts(
    amounts: impl IntoIterator<Item = Amount>,
) -> Result<Amount, Amount> {
    let mut total = Amount::ZERO;
    for amount in amounts {
        if amount > Amount::MAX_MONEY {
            return Err(amount);
        }
        total = total
            .checked_add(amount)
            .filter(|&t| t <= Amount::MAX_MONEY)
            .ok_or(amount)?;
    }
    Ok(total)
}

#[cfg(test)]
mod test {
    use crate::{
        protocol::legacy_messages::NextHopInfo,
        utill::{fee_at_rate_sats, MIN_RELAY_FEE_RATE},
    };

    use super::*;
    use bitcoin::{
        consensus::encode::deserialize,
        hashes::hex::FromHex,
        secp256k1::{
            self,
            rand::{random, thread_rng, Rng},
        },
        PrivateKey,
    };
    use core::panic;
    use std::str::FromStr;

    const TEST_CURRENT_HEIGHT: u32 = 100;

    #[test]
    fn contract_template_check_rejects_lookalike_scripts() {
        let secp = Secp256k1::new();
        let key =
            |b: u8| PublicKey::new(SecretKey::from_slice(&[b; 32]).unwrap().public_key(&secp));
        let (hashlock_pk, timelock_pk, attacker_pk) = (key(1), key(2), key(3));
        let hashvalue = Hash160::hash(&[9u8; 32]);
        let locktime = 140u16;

        let contract =
            create_contract_redeemscript(&hashlock_pk, &timelock_pk, &hashvalue, &locktime);
        assert!(check_contract_redeemscript_template(&contract).is_ok());

        // Every positional reader sees the expected hash, hashlock key and
        // locktime, but the script spends with the attacker's key alone.
        let lookalike = Builder::new()
            .push_opcode(opcodes::all::OP_SIZE)
            .push_opcode(opcodes::all::OP_SWAP)
            .push_opcode(opcodes::all::OP_HASH160)
            .push_slice(hashvalue.to_byte_array())
            .push_opcode(opcodes::all::OP_EQUAL)
            .push_opcode(opcodes::all::OP_2DROP)
            .push_key(&hashlock_pk)
            .push_opcode(opcodes::all::OP_DROP)
            .push_opcode(opcodes::all::OP_NOP)
            .push_opcode(opcodes::all::OP_NOP)
            .push_key(&timelock_pk)
            .push_opcode(opcodes::all::OP_DROP)
            .push_int(locktime as i64)
            .push_opcode(opcodes::all::OP_DROP)
            .push_key(&attacker_pk)
            .push_opcode(opcodes::all::OP_CHECKSIG)
            .into_script();
        assert_eq!(read_hashvalue_from_contract(&lookalike).unwrap(), hashvalue);
        assert_eq!(
            read_hashlock_pubkey_from_contract(&lookalike).unwrap(),
            hashlock_pk
        );
        assert_eq!(read_contract_locktime(&lookalike).unwrap(), locktime);
        assert!(check_contract_redeemscript_template(&lookalike).is_err());

        // Any single changed byte fails as well.
        let mut tampered = contract.to_bytes();
        let last = tampered.len() - 1;
        tampered[last] = opcodes::all::OP_CHECKSIGVERIFY.to_u8();
        assert!(check_contract_redeemscript_template(Script::from_bytes(&tampered)).is_err());
    }

    #[test]
    fn contract_timelock_pubkey_must_be_compressed() {
        let secp = Secp256k1::new();
        let key =
            |b: u8| PublicKey::new(SecretKey::from_slice(&[b; 32]).unwrap().public_key(&secp));
        let (hashlock_pk, compressed) = (key(1), key(2));
        let uncompressed = PublicKey::new_uncompressed(compressed.inner);
        let hashvalue = Hash160::hash(&[9u8; 32]);
        let locktime = 140u16;

        let check = |timelock_pk: &PublicKey| {
            let contract =
                create_contract_redeemscript(&hashlock_pk, timelock_pk, &hashvalue, &locktime);
            let output = TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: redeemscript_to_scriptpubkey(&contract).unwrap(),
            };
            [
                read_timelock_pubkey_from_contract(&contract)
                    .map(|read| assert_eq!(read, *timelock_pk)),
                check_contract_redeemscript_template(&contract),
                is_contract_out_valid(
                    &output,
                    &hashlock_pk,
                    timelock_pk,
                    &hashvalue,
                    &locktime,
                    &0,
                ),
            ]
        };

        for result in check(&compressed) {
            result.unwrap();
        }
        for result in check(&uncompressed) {
            let error = result.unwrap_err();
            assert!(
                format!("{error:?}").contains("timelock pubkey must be compressed"),
                "{:?}",
                error
            );
        }
    }

    fn read_pubkeys_from_contract_reedimscript(
        contract_script: &Script,
    ) -> Result<(PublicKey, PublicKey), &'static str> {
        let script_bytes = contract_script.to_bytes();

        let hashpub =
            PublicKey::from_slice(&script_bytes[27..60]).map_err(|_| "Bad pubkey data")?;
        let timepub =
            PublicKey::from_slice(&script_bytes[65..98]).map_err(|_| "Bad pubkey data")?;

        Ok((hashpub, timepub))
    }

    #[test]
    fn test_maker_pubkey_computation() {
        let secp = Secp256k1::new();
        let sk =
            PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();
        let pubkey = sk.public_key(&secp);
        let nonce = SecretKey::from_slice(&[2; 32]).unwrap();
        let maker_key_computed = calculate_pubkey_from_nonce(&pubkey, &nonce).unwrap();
        let expected_pubkey = PublicKey::from_str(
            "03bf98c86c3d536136378cf43ac42861ece609de87f5a44e19b730e8e9bd791938",
        )
        .unwrap();
        assert_eq!(expected_pubkey, maker_key_computed);
    }

    #[test]
    fn test_maker_pubkey_nonce_derviation() {
        let secp = Secp256k1::new();
        let privkey_org =
            PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();
        let pubkey_org = privkey_org.public_key(&secp);
        let (pubkey_derived, nonce) = derive_maker_pubkey_and_nonce(&pubkey_org).unwrap();
        let nonce_point = secp256k1::PublicKey::from_secret_key(&secp, &nonce);
        let expected_derivation = PublicKey {
            compressed: true,
            inner: pubkey_org.inner.combine(&nonce_point).unwrap(),
        };
        assert_eq!(pubkey_derived, expected_derivation);
    }

    #[test]
    fn test_contract_script_generation() {
        // create a random hashvalue
        let hashvalue = Hash160::from_slice(&thread_rng().gen::<[u8; 20]>()).unwrap();

        let pub_hashlock = PublicKey::from_str(
            "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af",
        )
        .unwrap();

        let pub_timelock = PublicKey::from_str(
            "039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef",
        )
        .unwrap();

        // Use an u16 to strictly positive 2 byte integer
        let locktime = random::<u16>();

        let contract_script =
            create_contract_redeemscript(&pub_hashlock, &pub_timelock, &hashvalue, &locktime);

        // Get the byte encoded locktime for script
        let locktime_bytecode = Builder::new().push_int(locktime as i64).into_script();

        // Below is hand made script string that should be expected
        let expected = "827ca914".to_owned()
            + &hashvalue.to_string()
            + "876321"
            + &pub_hashlock.to_string()[..]
            + "0120006721"
            + &pub_timelock.to_string()[..]
            + "00"
            + &format!("{locktime_bytecode:x}")
            + "68b2757b88ac";

        assert_eq!(&format!("{contract_script:x}"), &expected);

        // Check data extraction from script is also working
        assert_eq!(
            read_hashvalue_from_contract(&contract_script).unwrap(),
            hashvalue
        );
        assert_eq!(read_contract_locktime(&contract_script).unwrap(), locktime);

        // A contract with 3-byte locktime exceeding u16 range (e.g. 65536) must error
        let overflowing_contract = Builder::new()
            .push_opcode(opcodes::all::OP_SIZE)
            .push_opcode(opcodes::all::OP_SWAP)
            .push_opcode(opcodes::all::OP_HASH160)
            .push_slice(hashvalue.to_byte_array())
            .push_opcode(opcodes::all::OP_EQUAL)
            .push_opcode(opcodes::all::OP_IF)
            .push_key(&pub_hashlock)
            .push_int(32)
            .push_int(0)
            .push_opcode(opcodes::all::OP_ELSE)
            .push_key(&pub_timelock)
            .push_int(0)
            .push_slice([0x00, 0x00, 0x01])
            .push_opcode(opcodes::all::OP_ENDIF)
            .push_opcode(opcodes::all::OP_CSV)
            .push_opcode(opcodes::all::OP_DROP)
            .push_opcode(opcodes::all::OP_ROT)
            .push_opcode(opcodes::all::OP_EQUALVERIFY)
            .push_opcode(opcodes::all::OP_CHECKSIG)
            .into_script();
        assert!(read_contract_locktime(&overflowing_contract).is_err());
    }

    #[test]
    fn test_pubkey_extraction_from_2of2_multisig() {
        // Create pubkeys to contruct 2of2 multi
        let pub1 = PublicKey::from_str(
            "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af",
        )
        .unwrap();

        let pub2 = PublicKey::from_str(
            "039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef",
        )
        .unwrap();

        let multisig = create_multisig_redeemscript(&pub1, &pub2);

        // Check script generation works
        assert_eq!(
            format!("{multisig:x}"),
            "5221032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af21039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef52ae"
        );

        // Check pubkey fetching from the script works
        let (fetched_pub1, fetched_pub2) =
            read_pubkeys_from_multisig_redeemscript(&multisig).unwrap();

        assert_eq!(fetched_pub1, pub1);
        assert_eq!(fetched_pub2, pub2);
    }

    #[test]
    fn test_find_funding_output() {
        // Create a 20f2 multi + another random spk
        let multisig_redeemscript = ScriptBuf::from(
            Vec::from_hex(
                "5221032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af21039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef52ae"
            ).unwrap()
        );
        let another_script = ScriptBuf::from(
            Vec::from_hex(
                "020000000156944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d2a0000000000000000014871000000000000220020dad1b452caf4a0f26aecf1cc43aaae9b903a043c34f75ad9a36c86317b22236800000000"
            ).unwrap()
        );

        let multi_script_pubkey = redeemscript_to_scriptpubkey(&multisig_redeemscript).unwrap();
        let another_script_pubkey = redeemscript_to_scriptpubkey(&another_script).unwrap();

        // Create the funding transaction
        let funding_tx = Transaction {
            input: vec![TxIn {
                previous_output: OutPoint::from_str(
                    "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:42",
                )
                .unwrap(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
                script_sig: ScriptBuf::new(),
            }],
            output: vec![
                TxOut {
                    script_pubkey: another_script_pubkey,
                    value: Amount::from_sat(2000),
                },
                TxOut {
                    script_pubkey: multi_script_pubkey,
                    value: Amount::from_sat(3000),
                },
            ],
            lock_time: LockTime::from_height(TEST_CURRENT_HEIGHT).unwrap(),
            version: Version::TWO,
        };

        let funding_info = FundingTxInfo {
            funding_tx,
            multisig_redeemscript,
            multisig_nonce: SecretKey::new(&mut thread_rng()),
            contract_redeemscript: ScriptBuf::new(),
            hashlock_nonce: SecretKey::new(&mut thread_rng()),
        };

        // Check the correct 2of2 multisig output is extracted from funding tx
        assert_eq!(1u32, find_funding_output_index(&funding_info).unwrap());
    }

    #[test]
    fn test_contract_tx_miscellaneous() {
        let contract_script = ScriptBuf::from(
            Vec::from_hex(
                "827ca91414cdf8fe0b7b2db2bd976f27fb6f3cd5f9228633876321038cc778b555c3fe2b01d1b550a07\
            d26e38c026c4c4e1dee2a41f0431283230ee0012000672102b6b9ab72d42fb625a24598a792fa5346aa\
            64d728b446f7560f4ce1c29378b22c00012868b2757b88ac"
            ).unwrap()
        );

        // Contract transaction spending utxo, randomly choosen
        let spending_utxo = OutPoint::from_str(
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:42",
        )
        .unwrap();

        // Create a contract transaction spending the above utxo. The golden
        // hex was regenerated at the 1 sat/vB relay floor (fee 150 sats);
        // the old 2 sat/vB floor paid 300.
        let contract_tx = create_receivers_contract_tx(
            spending_utxo,
            Amount::from_sat(30000),
            &contract_script,
            MIN_RELAY_FEE_RATE,
        )
        .unwrap();

        // Check creation matches expectation
        let expected_tx_hex = String::from(
            "020000000156944c5d3f98413ef45cf54545538103cc9f298e057\
            5820ad3591376e2e0f65d2a0000000000000000019a740000000000002200200ed322603ee06987031788\
            2801ce84362bf3eff64df77389f6d14375c121706f00000000",
        );
        let expected_tx: Transaction =
            deserialize(&Vec::from_hex(&expected_tx_hex).unwrap()).unwrap();
        assert_eq!(expected_tx, contract_tx);

        // Extract contract script data
        let hashvalue = read_hashvalue_from_contract(&contract_script).unwrap();
        let locktime = read_contract_locktime(&contract_script).unwrap();
        let (pub1, pub2) = read_pubkeys_from_contract_reedimscript(&contract_script).unwrap();

        // Validates if contract outpoint is correct
        assert!(is_contract_out_valid(
            &contract_tx.output[0],
            &pub1,
            &pub2,
            &hashvalue,
            &locktime,
            &2
        )
        .is_ok());

        // Validate if the contract transaction is spending correct utxo
        assert!(validate_contract_tx(&contract_tx, Some(&spending_utxo), &contract_script).is_ok());

        // Error Cases---------------------------------------------
        // Check validation against wrong spending outpoint
        if let ProtocolError::General(message) = validate_contract_tx(
            &contract_tx,
            Some(
                &OutPoint::from_str(
                    "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:40",
                )
                .unwrap(),
            ),
            &contract_script,
        )
        .unwrap_err()
        {
            assert_eq!(message, "Not spending the funding outpoint");
        } else {
            panic!();
        }

        // Push one more input in contract transaction
        let mut contract_tx_err1 = contract_tx.clone();
        contract_tx_err1.input.push(TxIn {
            previous_output: OutPoint::from_str(
                "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:42",
            )
            .unwrap(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
            script_sig: ScriptBuf::new(),
        });
        // Verify validation fails
        if let ProtocolError::General(message) =
            validate_contract_tx(&contract_tx_err1, Some(&spending_utxo), &contract_script)
                .unwrap_err()
        {
            assert_eq!(message, "Invalid number of inputs or outputs");
        } else {
            panic!();
        }

        // Change contract transaction to pay into wrong output
        let mut contract_tx_err2 = contract_tx;
        let multisig_redeemscript = ScriptBuf::from(
            Vec::from_hex(
                "5221032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af21039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef52ae"
            ).unwrap()
        );
        let multi_script_pubkey = redeemscript_to_scriptpubkey(&multisig_redeemscript).unwrap();
        contract_tx_err2.output[0] = TxOut {
            script_pubkey: multi_script_pubkey,
            value: Amount::from_sat(3000),
        };
        // Verify validation fails
        if let ProtocolError::General(message) =
            validate_contract_tx(&contract_tx_err2, Some(&spending_utxo), &contract_script)
                .unwrap_err()
        {
            assert_eq!(message, "Doesn't pay to requested contract");
        } else {
            panic!();
        }
    }

    #[test]
    fn test_contract_tx_fee_at_non_floor_rate() {
        let contract_script = ScriptBuf::from(
            Vec::from_hex(
                "827ca91414cdf8fe0b7b2db2bd976f27fb6f3cd5f9228633876321038cc778b555c3fe2b01d1b550a07\
            d26e38c026c4c4e1dee2a41f0431283230ee0012000672102b6b9ab72d42fb625a24598a792fa5346aa\
            64d728b446f7560f4ce1c29378b22c00012868b2757b88ac"
            ).unwrap()
        );
        let spending_utxo = OutPoint::from_str(
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:42",
        )
        .unwrap();

        // The floor rate would hide a broken rate parameterization, so pin 3
        // sat/vB: fee = CONTRACT_TX_VSIZE x 3, output = input - fee.
        let feerate = 3.0;
        let input_value = Amount::from_sat(30000);
        let expected_fee = CONTRACT_TX_VSIZE * feerate as u64;

        for contract_tx in [
            create_senders_contract_tx(spending_utxo, input_value, &contract_script, feerate)
                .unwrap(),
            create_receivers_contract_tx(spending_utxo, input_value, &contract_script, feerate)
                .unwrap(),
        ] {
            assert_eq!(contract_tx.input[0].previous_output, spending_utxo);
            let fee = input_value.to_sat() - contract_tx.output[0].value.to_sat();
            assert_eq!(fee, expected_fee);
            assert_eq!(
                contract_tx.output[0].value,
                input_value - Amount::from_sat(expected_fee)
            );
        }
    }

    #[test]
    fn contract_tx_rejects_funding_below_the_fee() {
        let contract_script = ScriptBuf::from(
            Vec::from_hex(
                "827ca91414cdf8fe0b7b2db2bd976f27fb6f3cd5f9228633876321038cc778b555c3fe2b01d1b550a07\
            d26e38c026c4c4e1dee2a41f0431283230ee0012000672102b6b9ab72d42fb625a24598a792fa5346aa\
            64d728b446f7560f4ce1c29378b22c00012868b2757b88ac"
            ).unwrap()
        );
        let spending_utxo = OutPoint::from_str(
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:42",
        )
        .unwrap();

        // A funding output worth less than the fee must fail the swap, not
        // panic the handler thread on the checked_sub. The sender entry point
        // is covered by `sender_contract_rejects_dust_outputs`.
        let below_fee = Amount::from_sat(CONTRACT_TX_VSIZE);
        let error = create_receivers_contract_tx(spending_utxo, below_fee, &contract_script, 3.0)
            .expect_err("a funding output below the fee must fail");
        let ProtocolError::General(message) = error else {
            panic!("expected a general protocol error, got {:?}", error);
        };
        assert_eq!(message, "Funding output below contract tx fee");
    }

    #[test]
    fn test_contract_sig_validation() {
        // First create a funding transaction
        let secp = Secp256k1::new();
        let priv_1 =
            PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();
        let priv_2 =
            PrivateKey::from_wif("5JYkZjmN7PVMjJUfJWfRFwtuXTGB439XV6faajeHPAM9Z2PT2R3").unwrap();

        let pub1 = priv_1.public_key(&secp);
        let pub2 = priv_2.public_key(&secp);

        let funding_outpoint_script = create_multisig_redeemscript(&pub1, &pub2);

        let funding_spk = redeemscript_to_scriptpubkey(&funding_outpoint_script).unwrap();

        let funding_tx = Transaction {
            input: vec![TxIn {
                // random outpoint
                previous_output: OutPoint::from_str(
                    "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:42",
                )
                .unwrap(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
                script_sig: ScriptBuf::new(),
            }],
            output: vec![TxOut {
                script_pubkey: funding_spk,
                value: Amount::from_sat(2000),
            }],
            lock_time: LockTime::from_height(TEST_CURRENT_HEIGHT).unwrap(),
            version: Version::TWO,
        };

        // Create the contract transaction spending the funding outpoint
        let funding_outpoint = OutPoint::new(funding_tx.compute_txid(), 0);

        let contract_script = ScriptBuf::from(
            Vec::from_hex(
                "827ca914cdccf6695323f22d061a58c398deba38bba47148876321032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af0120006721039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef000812dabb690fe0fd3768b2757b88ac"
            ).unwrap()
        );

        let contract_tx = create_receivers_contract_tx(
            funding_outpoint,
            funding_tx.output[0].value,
            &contract_script,
            MIN_RELAY_FEE_RATE,
        )
        .unwrap();

        // priv1 signs the contract and verify
        let sig1 = sign_contract_tx(
            &contract_tx,
            &funding_outpoint_script,
            funding_tx.output[0].value,
            &priv_1.inner,
        )
        .unwrap();

        assert!(verify_contract_tx_sig(
            &contract_tx,
            &funding_outpoint_script,
            funding_tx.output[0].value,
            &pub1,
            &sig1
        )
        .is_ok());

        // The same signature under any other sighash flag is refused.
        for sighash_type in [
            EcdsaSighashType::None,
            EcdsaSighashType::Single,
            EcdsaSighashType::AllPlusAnyoneCanPay,
            EcdsaSighashType::NonePlusAnyoneCanPay,
            EcdsaSighashType::SinglePlusAnyoneCanPay,
        ] {
            let error = verify_contract_tx_sig(
                &contract_tx,
                &funding_outpoint_script,
                funding_tx.output[0].value,
                &pub1,
                &Signature {
                    signature: sig1.signature,
                    sighash_type,
                },
            )
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    ProtocolError::General("Contract signature is not SIGHASH_ALL")
                ),
                "{}: {:?}",
                sighash_type,
                error
            );
        }

        // priv2 signs the contract and verify
        let sig2 = sign_contract_tx(
            &contract_tx,
            &funding_outpoint_script,
            funding_tx.output[0].value,
            &priv_2.inner,
        )
        .unwrap();

        assert!(verify_contract_tx_sig(
            &contract_tx,
            &funding_outpoint_script,
            funding_tx.output[0].value,
            &pub2,
            &sig2
        )
        .is_ok());
    }

    #[test]
    fn test_check_multisig_has_pubkey() {
        let secp = Secp256k1::new();

        let privkey_1 =
            PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();
        let privkey_2 =
            PrivateKey::from_wif("cVbZ8ovhye9AoAHFsqobCf7LxbXDAECy9Kb8TZdfsDYMZGBUyCnm").unwrap();

        let pubkey_1 = privkey_1.public_key(&secp);
        let pubkey_2 = privkey_2.public_key(&secp);

        let (pubkey_derived_1, nonce_1) = derive_maker_pubkey_and_nonce(&pubkey_1).unwrap();
        let (pubkey_derived_2, nonce_2) = derive_maker_pubkey_and_nonce(&pubkey_2).unwrap();

        let script_value = create_multisig_redeemscript(&pubkey_derived_1, &pubkey_derived_2);
        let script = script_value.as_script();

        let check_multisig_value_1 = check_multisig_has_pubkey(script, &pubkey_1, &nonce_1);

        assert!(check_multisig_value_1.is_ok());

        let check_multisig_value_2 = check_multisig_has_pubkey(script, &pubkey_derived_2, &nonce_2);
        let val = match check_multisig_value_2.unwrap_err() {
            ProtocolError::General(mess) => mess,
            _ => "Not in path",
        };
        assert_eq!(val, "Wrong pubkeys in multisig_redeemscript");
    }

    #[test]
    fn test_check_hashlock_has_pubkey() {
        let hash_value = Hash160::from_slice(&thread_rng().gen::<[u8; 20]>()).unwrap();

        let secp = Secp256k1::new();
        let private_key_1 =
            PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();
        let public_key_1 = private_key_1.public_key(&secp);
        let (pub_hashlock, nonce) = derive_maker_pubkey_and_nonce(&public_key_1).unwrap();

        let pub_timelock = PublicKey::from_str(
            "039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef",
        )
        .unwrap();

        let locktime = random::<u16>();

        let contract_script =
            create_contract_redeemscript(&pub_hashlock, &pub_timelock, &hash_value, &locktime);
        let contract_redeemscript = contract_script.as_script();

        let error_message = check_hashlock_has_pubkey(contract_redeemscript, &public_key_1, &nonce);
        assert!(error_message.is_ok());

        let error =
            check_hashlock_has_pubkey(contract_redeemscript, &pub_hashlock, &nonce).unwrap_err();

        let error_description = match error {
            ProtocolError::General(message) => message,
            _ => "Not the current Path",
        };

        assert_eq!(
            error_description,
            "Contract hashlock pubkey doesn't match with key derived from nonce"
        );
    }

    #[test]
    fn test_read_hashlock_pubkey_from_contract() {
        let hashvalue = Hash160::from_slice(&thread_rng().gen::<[u8; 20]>()).unwrap();

        let pub_hashlock = PublicKey::from_str(
            "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af",
        )
        .unwrap();

        let pub_timelock = PublicKey::from_str(
            "039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef",
        )
        .unwrap();

        let locktime = random::<u16>();

        let contract_script =
            create_contract_redeemscript(&pub_hashlock, &pub_timelock, &hashvalue, &locktime);

        let test_hashlock_pubkey_1 = read_hashlock_pubkey_from_contract(&contract_script).unwrap();

        assert_eq!(pub_hashlock, test_hashlock_pubkey_1);

        let mut byte = contract_script.to_bytes();
        while byte.len() > 60 {
            byte.pop();
        }

        let altered_contract_script = ScriptBuf::from_bytes(byte);

        let test_hashlock_pubkey_2 =
            read_hashlock_pubkey_from_contract(&altered_contract_script).unwrap_err();
        let error_message = match test_hashlock_pubkey_2 {
            ProtocolError::General(msg) => msg,
            _ => "Not the correct Path",
        };

        assert_eq!(error_message, "Contract redeemscript too short");
    }

    #[test]
    fn test_check_reedemscript_is_multisig() {
        let initial_redeem_script = ScriptBuf::from(
            Vec::from_hex(
                "5221032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af21039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef52ae"
            ).unwrap()
        );
        let valid_multisig_script = initial_redeem_script.as_script();

        assert!(check_reedemscript_is_multisig(valid_multisig_script).is_ok());

        let multiscript_redeemscript_2 = initial_redeem_script.as_script();
        let mut invalid_length_script = multiscript_redeemscript_2.to_bytes();
        invalid_length_script.pop();

        let result_invalid_length =
            check_reedemscript_is_multisig(Script::from_bytes(&invalid_length_script)).unwrap_err();
        let error_message_invalid_length = match result_invalid_length {
            ProtocolError::General(msg) => msg,
            _ => "Incorrect path",
        };
        assert_eq!(
            error_message_invalid_length,
            "Wrong multisig_redeemscript length"
        );
        invalid_length_script.push(232);
        let result_invalid_template =
            check_reedemscript_is_multisig(Script::from_bytes(&invalid_length_script)).unwrap_err();

        let error_message_invalid_template = match result_invalid_template {
            ProtocolError::General(msg) => msg,
            _ => "Incorrect path",
        };
        assert_eq!(
            error_message_invalid_template,
            "Redeemscript not matching multisig template"
        );
    }

    #[test]
    fn only_the_canonical_multisig_redeemscript_is_accepted() {
        let canonical = Vec::from_hex(
            "5221032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af21039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef52ae"
        )
        .unwrap();
        let (key1, key2) = (&canonical[2..35], &canonical[36..69]);
        let script = |first: &[u8], second: &[u8]| {
            ScriptBuf::from([&[0x52, 0x21], first, &[0x21], second, &[0x52, 0xae]].concat())
        };
        let check = |script: ScriptBuf| check_reedemscript_is_multisig(&script);

        check(script(key1, key2)).unwrap();
        assert!(matches!(
            check(script(key2, key1)),
            Err(ProtocolError::General(
                "Multisig redeemscript pubkeys are not in canonical order"
            ))
        ));
        assert!(matches!(
            check(script(key1, key1)),
            Err(ProtocolError::General(
                "Multisig redeemscript repeats one pubkey"
            ))
        ));
        // Right shape, but one push is not a point on the curve.
        for (first, second) in [(&[0xff; 33][..], key2), (key1, &[0xff; 33][..])] {
            assert!(check(script(first, second)).is_err());
        }
        // 1-of-2 instead of 2-of-2.
        let mut malformed = canonical.clone();
        malformed[0] = 0x51;
        assert!(matches!(
            check(malformed.into()),
            Err(ProtocolError::General(
                "Redeemscript not matching multisig template"
            ))
        ));
    }

    #[test]
    fn calculate_swap_fee_normal() {
        // Test with typical values
        let base_fee_sat = fee_at_rate_sats(150, MIN_RELAY_FEE_RATE).unwrap();
        let amt_rel_fee_pct = 2.5;
        let time_rel_fee_pct = 0.1;
        let swap_amount = 100_000;
        let refund_locktime = 20;

        let expected_fee = 4650;

        let calculated_fee = calculate_swap_fee(
            swap_amount,
            refund_locktime,
            base_fee_sat,
            amt_rel_fee_pct,
            time_rel_fee_pct,
        );

        assert_eq!(calculated_fee, expected_fee);

        // Test with zero values
        assert_eq!(
            calculate_swap_fee(swap_amount, refund_locktime, 0, 0.0, 0.0),
            0
        );

        // Test with only the absolute fee being non-zero
        assert_eq!(
            calculate_swap_fee(swap_amount, refund_locktime, base_fee_sat, 0.0, 0.0),
            150
        );

        // Test with only the relative fees being non-zero
        assert_eq!(
            calculate_swap_fee(
                swap_amount,
                refund_locktime,
                0,
                amt_rel_fee_pct,
                time_rel_fee_pct
            ),
            4500
        );
    }

    #[test]
    fn test_apply_two_signatures_to_2of2_multisig_spend() {
        let secp = Secp256k1::new();
        let priv_1 =
            PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();
        let priv_2 =
            PrivateKey::from_wif("5JYkZjmN7PVMjJUfJWfRFwtuXTGB439XV6faajeHPAM9Z2PT2R3").unwrap();

        let pub_1 = priv_1.public_key(&secp);
        let pub_2 = priv_2.public_key(&secp);

        let multisig_2_of_2_redeemscript_buf = create_multisig_redeemscript(&pub_1, &pub_2);
        let mutlisig_2_of_2_redeemscript = multisig_2_of_2_redeemscript_buf.as_script();

        let msg = b"0123456789abcdefghijklmnopqrstuv";
        let sig_1 = Signature {
            signature: secp
                .sign_ecdsa_low_r(&Message::from_digest_slice(msg).unwrap(), &priv_1.inner),
            sighash_type: EcdsaSighashType::All,
        };
        let sig_2 = Signature {
            signature: secp
                .sign_ecdsa_low_r(&Message::from_digest_slice(msg).unwrap(), &priv_2.inner),
            sighash_type: EcdsaSighashType::All,
        };
        let mut tx_input_1 = TxIn::default();
        let mut tx_input_2 = TxIn::default();
        apply_two_signatures_to_2of2_multisig_spend(
            &pub_1,
            &pub_2,
            &sig_1,
            &sig_2,
            &mut tx_input_1,
            mutlisig_2_of_2_redeemscript,
        );

        tx_input_2.witness.push(Vec::new()); //first is multisig dummy
        tx_input_2.witness.push(sig_2.to_vec());
        tx_input_2.witness.push(sig_1.to_vec());
        tx_input_2
            .witness
            .push(mutlisig_2_of_2_redeemscript.to_bytes());

        assert_eq!(tx_input_1, tx_input_2);

        // opposite pubkey order

        let mut tx_input_1 = TxIn::default();
        let mut tx_input_2 = TxIn::default();
        apply_two_signatures_to_2of2_multisig_spend(
            &pub_2,
            &pub_1,
            &sig_2,
            &sig_1,
            &mut tx_input_1,
            mutlisig_2_of_2_redeemscript,
        );

        tx_input_2.witness.push(Vec::new()); //first is multisig dummy
        tx_input_2.witness.push(sig_2.to_vec());
        tx_input_2.witness.push(sig_1.to_vec());
        tx_input_2
            .witness
            .push(mutlisig_2_of_2_redeemscript.to_bytes());

        assert_eq!(tx_input_1, tx_input_2);
    }

    #[test]
    fn test_check_hashvalues_are_equal() {
        let secp = Secp256k1::new();
        let priv_1 =
            PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();
        let priv_2 =
            PrivateKey::from_wif("5JYkZjmN7PVMjJUfJWfRFwtuXTGB439XV6faajeHPAM9Z2PT2R3").unwrap();

        let pub_1 = priv_1.public_key(&secp);
        let pub_2 = priv_2.public_key(&secp);
        // Create a 20f2 multi + another random spk
        let multisig_redeemscript = ScriptBuf::from(
            Vec::from_hex(
                "5221032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af21039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef52ae"
            ).unwrap()
        );
        let another_script = ScriptBuf::from(
            Vec::from_hex(
                "020000000156944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d2a0000000000000000014871000000000000220020dad1b452caf4a0f26aecf1cc43aaae9b903a043c34f75ad9a36c86317b22236800000000"
            ).unwrap()
        );

        let multi_script_pubkey = redeemscript_to_scriptpubkey(&multisig_redeemscript).unwrap();
        let another_script_pubkey = redeemscript_to_scriptpubkey(&another_script).unwrap();

        // Create the funding transaction
        let funding_tx = Transaction {
            input: vec![TxIn {
                previous_output: OutPoint::from_str(
                    "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456:42",
                )
                .unwrap(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
                script_sig: ScriptBuf::new(),
            }],
            output: vec![
                TxOut {
                    script_pubkey: another_script_pubkey,
                    value: Amount::from_sat(2000),
                },
                TxOut {
                    script_pubkey: multi_script_pubkey,
                    value: Amount::from_sat(3000),
                },
            ],
            lock_time: LockTime::from_height(TEST_CURRENT_HEIGHT).unwrap(),
            version: Version::TWO,
        };

        let hash_value_1 = Hash160::from_slice(&thread_rng().gen::<[u8; 20]>()).unwrap();

        let pub_hashlock = PublicKey::from_str(
            "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af",
        )
        .unwrap();

        let pub_timelock = PublicKey::from_str(
            "039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef",
        )
        .unwrap();

        // Use an u16 to strictly positive 2 byte integer
        let locktime = random::<u16>();

        let contract_script_1 =
            create_contract_redeemscript(&pub_hashlock, &pub_timelock, &hash_value_1, &locktime);

        let funding_info_1 = FundingTxInfo {
            funding_tx: funding_tx.clone(),
            multisig_redeemscript: multisig_redeemscript.clone(),
            multisig_nonce: SecretKey::new(&mut thread_rng()),
            contract_redeemscript: contract_script_1,
            hashlock_nonce: SecretKey::new(&mut thread_rng()),
        };

        let funding_proof = ProofOfFunding {
            confirmed_funding_txes: vec![funding_info_1.clone()],
            next_openswap_info: vec![NextHopInfo {
                next_hashlock_pubkey: pub_1,
                next_multisig_pubkey: pub_2,
                next_multisig_nonce: SecretKey::new(&mut thread_rng()),
                next_hashlock_nonce: SecretKey::new(&mut thread_rng()),
            }],
            refund_locktime: u16::default(),
            id: "random".to_string(),
        };

        // case with same hash value
        let hash_value_from_fn = check_hashvalues_are_equal(&funding_proof).unwrap();
        assert_eq!(hash_value_from_fn, hash_value_1);

        // case with different hash value
        let hash_value_2 = Hash160::from_slice(&thread_rng().gen::<[u8; 20]>()).unwrap();

        let contract_script_2 =
            create_contract_redeemscript(&pub_hashlock, &pub_timelock, &hash_value_2, &locktime);

        let funding_info_2 = FundingTxInfo {
            funding_tx,
            multisig_redeemscript,
            multisig_nonce: SecretKey::new(&mut thread_rng()),
            contract_redeemscript: contract_script_2,
            hashlock_nonce: SecretKey::new(&mut thread_rng()),
        };

        let funding_proof = ProofOfFunding {
            confirmed_funding_txes: vec![funding_info_1, funding_info_2],
            next_openswap_info: vec![NextHopInfo {
                next_hashlock_pubkey: pub_1,
                next_multisig_pubkey: pub_2,
                next_multisig_nonce: SecretKey::new(&mut thread_rng()),
                next_hashlock_nonce: SecretKey::new(&mut thread_rng()),
            }],
            refund_locktime: u16::default(),
            id: "random".to_string(),
        };

        let hash_value_from_fn = check_hashvalues_are_equal(&funding_proof).unwrap_err();

        let error_message_invalid_length = match hash_value_from_fn {
            ProtocolError::General(msg) => msg,
            _ => "Incorrect path",
        };
        assert_eq!(
            error_message_invalid_length,
            "Contract redeemscript doesn't have equal hashvalues"
        );
    }

    #[test]
    fn claimed_amounts_above_the_cap_are_rejected_before_summing() {
        // Two of these would overflow a plain sum and panic the swap thread.
        let over_cap = Amount::from_sat(u64::MAX / 2);
        assert_eq!(sum_claimed_amounts([over_cap, over_cap]), Err(over_cap));

        let normal = Amount::from_sat(500_000);
        assert_eq!(
            sum_claimed_amounts([normal, normal]),
            Ok(Amount::from_sat(1_000_000))
        );

        // Multiple amounts that are individually <= MAX_MONEY but whose sum exceeds MAX_MONEY
        let one_sat = Amount::from_sat(1);
        assert_eq!(
            sum_claimed_amounts([Amount::MAX_MONEY, one_sat]),
            Err(one_sat)
        );

        let twenty_million_btc = Amount::from_sat(20_000_000 * 100_000_000);
        assert_eq!(
            sum_claimed_amounts([twenty_million_btc, twenty_million_btc]),
            Err(twenty_million_btc)
        );

        // Many amounts that would overflow u64 must error without panicking
        assert_eq!(
            sum_claimed_amounts(std::iter::repeat_n(Amount::MAX_MONEY, 10_000)),
            Err(Amount::MAX_MONEY)
        );
    }

    #[test]
    fn sender_contract_rejects_dust_outputs() {
        let secp = Secp256k1::new();
        let pubkey = |byte: u8| {
            PrivateKey::from_slice(&[byte; 32], bitcoin::NetworkKind::Test)
                .unwrap()
                .public_key(&secp)
        };
        let redeemscript = create_contract_redeemscript(
            &pubkey(1),
            &pubkey(2),
            &Hash160::from_slice(&[0u8; 20]).unwrap(),
            &50,
        );
        let input = OutPoint::null();
        let fee = fee_at_rate_sats(CONTRACT_TX_VSIZE, MIN_RELAY_FEE_RATE).unwrap();

        // An input below the fee fails at the fee check.
        let err = create_senders_contract_tx(input, Amount::from_sat(fee - 1), &redeemscript, 1.0)
            .expect_err("an input below the fee must fail");
        assert!(
            format!("{err:?}").contains("below contract tx fee"),
            "{:?}",
            err
        );

        // Zero or dust after the fee never relays: fails at the dust check.
        for input_value in [fee, fee + 100] {
            let err = create_senders_contract_tx(
                input,
                Amount::from_sat(input_value),
                &redeemscript,
                1.0,
            )
            .expect_err("a zero or dust contract output must fail");
            assert!(format!("{err:?}").contains("dust"), "{:?}", err);
        }

        // Above the dust threshold it builds.
        assert!(
            create_senders_contract_tx(input, Amount::from_sat(fee + 500), &redeemscript, 1.0)
                .is_ok()
        );
    }

    #[test]
    fn test_create_senders_contract_tx_exact_fee_deduction() {
        let secp = Secp256k1::new();
        let pubkey = |byte: u8| {
            PrivateKey::from_slice(&[byte; 32], bitcoin::NetworkKind::Test)
                .unwrap()
                .public_key(&secp)
        };
        let redeemscript = create_contract_redeemscript(
            &pubkey(1),
            &pubkey(2),
            &Hash160::from_slice(&[0u8; 20]).unwrap(),
            &50,
        );
        let dummy_op = OutPoint::null();
        let input_amount = Amount::from_sat(50_000);
        let fee_rate = 1.0;
        let tx =
            create_senders_contract_tx(dummy_op, input_amount, &redeemscript, fee_rate).unwrap();

        let fee_amount = fee_at_rate_sats(CONTRACT_TX_VSIZE, fee_rate).unwrap();
        assert_eq!(tx.output.len(), 1);
        assert_eq!(
            tx.output[0].value,
            input_amount - Amount::from_sat(fee_amount)
        );
    }

    #[test]
    fn short_multisig_redeemscript_is_rejected() {
        // The maker reads these pubkeys straight out of a peer's
        // `ProofOfFunding` (maker/legacy_handlers.rs:248), before
        // `check_reedemscript_is_multisig` runs in `verify_proof_of_funding`.
        let pub1 = PublicKey::from_str(
            "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af",
        )
        .unwrap();
        let pub2 = PublicKey::from_str(
            "039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef",
        )
        .unwrap();
        let multisig = create_multisig_redeemscript(&pub1, &pub2);

        // Truncations of a real script: 0 and 2 run off the first pubkey,
        // 35, 36 and 68 clear that read and run off the second.
        for len in [0usize, 2, 35, 36, 68] {
            let short = ScriptBuf::from(multisig.to_bytes()[..len].to_vec());
            let err = read_pubkeys_from_multisig_redeemscript(&short).unwrap_err();
            let message = match err {
                ProtocolError::General(msg) => msg,
                _ => "Incorrect path",
            };
            assert_eq!(message, "Multisig redeemscript too short", "at {len} bytes");
        }

        // 69 bytes is the shortest script holding both pubkeys, so the guard
        // has to admit it, and the full script still reads back.
        let both_keys = ScriptBuf::from(multisig.to_bytes()[..69].to_vec());
        assert!(read_pubkeys_from_multisig_redeemscript(&both_keys).is_ok());
        assert_eq!(
            read_pubkeys_from_multisig_redeemscript(&multisig).unwrap(),
            (pub1, pub2)
        );
    }

    /// One step of a parsed script, so a whole opcode sequence can be
    /// compared in one assertion.
    #[cfg(feature = "lightning-core")]
    #[derive(Debug, PartialEq, Eq)]
    enum Step {
        Op(bitcoin::opcodes::Opcode),
        Push(Vec<u8>),
    }

    #[cfg(feature = "lightning-core")]
    fn steps_of(script: &Script) -> Vec<Step> {
        script
            .instructions()
            .map(|instruction| match instruction.unwrap() {
                bitcoin::script::Instruction::Op(op) => Step::Op(op),
                bitcoin::script::Instruction::PushBytes(bytes) => {
                    Step::Push(bytes.as_bytes().to_vec())
                }
            })
            .collect()
    }

    /// Recovery picks the claim witness from the script itself, so the two
    /// constructions must never be confused: a preimage-only claim on an
    /// authorized script would hand `P` to the backend for nothing.
    #[cfg(feature = "lightning-core")]
    #[test]
    fn ln_swapout_auth_scripts_are_told_apart_from_preimage_only_ones() {
        let secp = Secp256k1::new();
        let pubkey = |byte: u8| {
            PrivateKey::from_slice(&[byte; 32], bitcoin::NetworkKind::Test)
                .unwrap()
                .public_key(&secp)
        };
        let hash_p = Hash160::hash(&[7u8; 32]);
        let hash_s = Hash160::hash(&[9u8; 32]);
        let authorized =
            create_ln_swapout_redeemscript(&pubkey(1), &pubkey(2), &hash_p, &hash_s, &50);
        let preimage_only = create_contract_redeemscript(&pubkey(1), &pubkey(2), &hash_p, &50);
        assert!(ln_swapout_claim_needs_auth(&authorized));
        assert!(!ln_swapout_claim_needs_auth(&preimage_only));
        assert!(!ln_swapout_claim_needs_auth(&ScriptBuf::new()));
        assert!(!ln_swapout_claim_needs_auth(&ScriptBuf::from_bytes(vec![
            0xa9
        ])));
    }

    /// The claim branch must demand both secrets and the refund branch must
    /// still be selected by an empty witness item. A script change here is a
    /// fund-safety change, and with no script interpreter in unit tests the
    /// opcode sequence is what can be checked: a transposed or missing opcode
    /// is the realistic failure, and it would either lock the funds or let
    /// them go with only one secret.
    #[cfg(feature = "lightning-core")]
    #[test]
    fn ln_swapout_redeemscript_requires_preimage_and_maker_auth() {
        let secp = Secp256k1::new();
        let pubkey = |byte: u8| {
            PrivateKey::from_slice(&[byte; 32], bitcoin::NetworkKind::Test)
                .unwrap()
                .public_key(&secp)
        };
        let hash_p = Hash160::hash(&[7u8; 32]);
        let hash_s = Hash160::hash(&[9u8; 32]);
        let locktime = 50u16;
        let script =
            create_ln_swapout_redeemscript(&pubkey(1), &pubkey(2), &hash_p, &hash_s, &locktime);

        use opcodes::all::*;
        assert_eq!(
            steps_of(&script),
            vec![
                // The auth secret is hashed first and selects the branch.
                // Hashing before OP_IF keeps the branch off caller-supplied
                // data, so malleability-from-OP_IF cannot apply.
                Step::Op(OP_HASH160),
                Step::Push(hash_s.as_byte_array().to_vec()),
                Step::Op(OP_EQUAL),
                Step::Op(OP_IF),
                // Claim: exactly 32 bytes matching H(P), then the taker key.
                // Without the size check the oversize-preimage attack
                // reopens.
                Step::Op(OP_SIZE),
                Step::Push(vec![32]),
                Step::Op(OP_EQUALVERIFY),
                Step::Op(OP_HASH160),
                Step::Push(hash_p.as_byte_array().to_vec()),
                Step::Op(OP_EQUALVERIFY),
                Step::Push(pubkey(1).to_bytes()),
                // Refund: CSV-gated, and it mentions neither secret.
                Step::Op(OP_ELSE),
                Step::Push(vec![locktime as u8]),
                Step::Op(OP_CSV),
                Step::Op(OP_DROP),
                Step::Push(pubkey(2).to_bytes()),
                Step::Op(OP_ENDIF),
                Step::Op(OP_CHECKSIG),
            ]
        );

        // A refund witness carries an empty vector where a claim carries the
        // auth secret. That selects the timelock branch only because an empty
        // item cannot hash to H(S): the design has no separate branch
        // selector, so this is the property holding it up.
        assert_ne!(Hash160::hash(&[]), hash_s);
    }

    /// The old reader must not silently accept the new layout: the scripts
    /// put their hash in different places, so a mixed-up script would
    /// otherwise yield a plausible-looking wrong hash.
    #[cfg(feature = "lightning-core")]
    #[test]
    fn hashvalue_reader_rejects_the_swapout_script() {
        let secp = Secp256k1::new();
        let pubkey = |byte: u8| {
            PrivateKey::from_slice(&[byte; 32], bitcoin::NetworkKind::Test)
                .unwrap()
                .public_key(&secp)
        };
        let script = create_ln_swapout_redeemscript(
            &pubkey(1),
            &pubkey(2),
            &Hash160::hash(&[7u8; 32]),
            &Hash160::hash(&[9u8; 32]),
            &50,
        );
        assert!(read_hashvalue_from_contract(&script).is_err());
    }
}

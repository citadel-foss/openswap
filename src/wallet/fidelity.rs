use crate::{
    protocol::common_messages::FidelityProof,
    utill::redeemscript_to_scriptpubkey,
    wallet::{
        infer_address_type, storage::SecretXpriv, AddressType, Blockchain, UTXOSpendInfo, Wallet,
    },
    watch_tower::utils::{extract_op_return_data, parse_fidelity_op_return},
};
use bitcoin::{
    absolute::{Height, LockTime, Time},
    bip32::{ChildNumber, DerivationPath},
    consensus::encode::{serialize, VarInt},
    hashes::{sha256d, Hash},
    opcodes::all::{OP_CHECKSIGVERIFY, OP_CLTV},
    script::{Builder, Instruction},
    secp256k1::{Keypair, Message, Secp256k1},
    Address, Amount, OutPoint, PublicKey, ScriptBuf, Transaction, Txid,
};
use bitcoind::bitcoincore_rpc::{
    json::{GetTransactionResultDetailCategory, ListUnspentResultEntry},
    jsonrpc::error::Error as JsonRpcError,
    Error as BitcoinRpcError,
};
use serde::{Deserialize, Serialize};
use serde_cbor::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    convert::TryFrom,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use super::{
    spend::{Change, SpendTarget},
    storage::Requires,
    WalletError,
};

// To (strongly) disincentivize Sybil behavior, the value assessment of the bond
// is based on the (time value of the bond)^x here x is the bond_value_exponent,
// where x > 1.
const BOND_VALUE_EXPONENT: f64 = 1.3;

// Interest rate used when calculating the value of fidelity bonds created
// by locking bitcoins in timelocked addresses
// See also:
// https://gist.github.com/chris-belcher/87ebbcbb639686057a389acb9ab3e25b#determining-interest-rate-r
// Set as a real number, i.e. 1 = 100% and 0.01 = 1%
const BOND_VALUE_INTEREST_RATE: f64 = 0.015;

/// Constant representing the derivation path for fidelity addresses.
const FIDELITY_DERIVATION_PATH: &str = "m/175'/2";
// Fidelity Bond relative timelock in number of blocks ( 1 block ~= 10mins)
// Must be between 12,960 (≈3 months) and 25,920 (≈6 months)
#[cfg(not(feature = "integration-test"))]
pub const MIN_FIDELITY_TIMELOCK: u32 = 12_960; // 3 months
#[cfg(not(feature = "integration-test"))]
pub const MAX_FIDELITY_TIMELOCK: u32 = 25_920; // 6 months

// Shorter for tests
#[cfg(feature = "integration-test")]
pub const MIN_FIDELITY_TIMELOCK: u32 = 800;
#[cfg(feature = "integration-test")]
pub const MAX_FIDELITY_TIMELOCK: u32 = 6_000;

/// Smallest bond amount in satoshis that a maker may lock, and that discovery
/// will announce. This is the raw locked amount, not the time-weighted value
/// `calculate_fidelity_value` computes; it exists to keep cheap bonds from
/// spamming taker registries. Makers and takers must agree on it: a maker
/// below this floor funds a valid bond that no taker ever discovers.
pub const MIN_FIDELITY_BOND_AMOUNT_SATS: u64 = 10_000;

/// Error structure defining possible fidelity related errors
#[derive(Debug)]
pub enum FidelityError {
    WrongScriptType,
    BondDoesNotExist,
    BondAlreadyRedeemed,
    BondLocktimeExpired,
    InvalidCertHash,
    /// The certificate is not signed by the bond key.
    InvalidCertSignature,
    General(String),
    InvalidBondLocktime,
    BondUncomfirmed,
    /// The bond key does not derive from the offer's tweak point, so the proof
    /// belongs to someone else.
    BondPubkeyMismatch,
    /// The signed bond amount is not what the chain output locks.
    BondAmountMismatch {
        claimed: Amount,
        actual: Amount,
    },
    /// The bond's funding transaction was evicted from the network and the
    /// wallet holds no stored raw transaction to rebroadcast, so the bond
    /// can never be recovered by this maker.
    BondTransactionMissing {
        index: u32,
    },
    /// The backend refused to rebroadcast the bond's stored transaction, and
    /// resending it unchanged cannot help: its fee or inputs no longer pass.
    /// The record stays, so the bond is adopted if it confirms elsewhere.
    BondBroadcastRefused {
        index: u32,
        reason: String,
    },
    /// The configured bond amount is below `MIN_FIDELITY_BOND_AMOUNT_SATS`, so
    /// the bond would fund but never be discovered by any taker.
    BondAmountTooLow {
        configured: u64,
        minimum: u64,
    },
}

impl std::fmt::Display for FidelityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FidelityError::WrongScriptType => write!(f, "Wrong script type for fidelity bond"),
            FidelityError::BondDoesNotExist => write!(f, "Fidelity bond does not exist"),
            FidelityError::BondAlreadyRedeemed => {
                write!(f, "Fidelity bond has already been redeemed")
            }
            FidelityError::BondLocktimeExpired => write!(f, "Fidelity bond locktime has expired"),
            FidelityError::InvalidCertHash => write!(f, "Invalid fidelity certificate hash"),
            FidelityError::InvalidCertSignature => {
                write!(f, "Fidelity certificate is not signed by the bond key")
            }
            FidelityError::InvalidBondLocktime => {
                write!(f, "Fidelity bond locktime is outside the acceptable range")
            }
            FidelityError::BondUncomfirmed => write!(f, "Fidelity bond transaction is unconfirmed"),
            FidelityError::BondPubkeyMismatch => {
                write!(f, "Fidelity bond does not correspond to the provided tweak point")
            }
            FidelityError::BondAmountMismatch { claimed, actual } => {
                write!(f, "Bond amount mismatch: claimed {claimed}, actual {actual}")
            }
            FidelityError::BondTransactionMissing { index } => write!(
                f,
                "fidelity bond at index {index} was evicted and has no stored transaction to rebroadcast"
            ),
            FidelityError::BondBroadcastRefused { index, reason } => write!(
                f,
                "the backend refused to rebroadcast fidelity bond at index {index}: {reason}"
            ),
            FidelityError::BondAmountTooLow {
                configured,
                minimum,
            } => write!(
                f,
                "Fidelity bond amount {configured} sats is below the minimum of {minimum} sats; \
                 takers would never discover it"
            ),
            FidelityError::General(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for FidelityError {}

// ------- Fidelity Helper Scripts -------------
#[allow(rustdoc::invalid_html_tags)]
/// Create a Fidelity Timelocked redeemscript.
/// Redeem script used
/// Old script: <locktime> <OP_CLTV> <OP_DROP> <pubkey> <OP_CHECKSIG>
/// The new script drops the extra byte <OP_DROP>
/// New script: <pubkey> <OP_CHECKSIGVERIFY> <locktime> <OP_CLTV>
fn fidelity_redeemscript(lock_time: &LockTime, pubkey: &PublicKey) -> ScriptBuf {
    Builder::new()
        .push_key(pubkey)
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_lock_time(*lock_time)
        .push_opcode(OP_CLTV)
        .into_script()
}

/// Verifies a fidelity bond by checking timelock validity,
/// certificate integrity, redeem script existence, and ECDSA signature correctness.
pub(crate) fn verify_fidelity_checks(
    proof: &FidelityProof,
    addr: &str,
    tx: Transaction,
    current_height: u64,
    confirmation_height: u32,
    tweakable_point: &PublicKey,
    tweak_chain_code: &bitcoin::bip32::ChainCode,
) -> Result<(), WalletError> {
    // Every height here is the one our own backend reported, so the maker's
    // claimed `conf_height` is never read and never needs checking.

    // Ensure fidelity bond timelock lies within allowed range
    let bond_height = proof
        .bond
        .lock_time
        .to_consensus_u32()
        .checked_sub(confirmation_height)
        .ok_or(FidelityError::InvalidBondLocktime)?;
    if !(MIN_FIDELITY_TIMELOCK..=MAX_FIDELITY_TIMELOCK).contains(&bond_height) {
        log::warn!(
            "Invalid fidelity bond timelock: {} blocks. Accepted range is [{}-{}] blocks.",
            bond_height,
            MIN_FIDELITY_TIMELOCK,
            MAX_FIDELITY_TIMELOCK
        );
        return Err(FidelityError::InvalidBondLocktime.into());
    }

    // Check if bond lock time has expired
    let lock_time = LockTime::from_height(current_height as u32)?;
    if lock_time > proof.bond.lock_time {
        return Err(FidelityError::BondLocktimeExpired.into());
    }

    // Verify certificate hash
    let expected_cert_hash = proof.bond.generate_cert_hash(addr, tweakable_point);
    if proof.cert_hash != expected_cert_hash {
        return Err(FidelityError::InvalidCertHash.into());
    }

    // Verify fidelity pubkey derivation from tweak key.
    // Only public_key and chain_code are used in BIP32 derivation;
    // network, depth, parent_fingerprint, child_number are metadata only.
    let offer_xpub = bitcoin::bip32::Xpub {
        network: bitcoin::NetworkKind::Main,
        depth: 1,
        parent_fingerprint: Default::default(),
        child_number: ChildNumber::Hardened { index: 0 },
        public_key: tweakable_point.inner,
        chain_code: *tweak_chain_code,
    };
    let secp = Secp256k1::new();
    let derived = offer_xpub.derive_pub(
        &secp,
        &[
            ChildNumber::Normal { index: 2 },
            ChildNumber::Normal {
                index: proof.bond.bond_index,
            },
        ],
    )?;
    if derived.public_key != proof.bond.pubkey.inner {
        return Err(FidelityError::BondPubkeyMismatch.into());
    }

    // Validate redeem script and corresponding output scriptPubKey
    let fidelity_redeem_script = fidelity_redeemscript(&proof.bond.lock_time, &proof.bond.pubkey);
    let derived_script_pubkey = redeemscript_to_scriptpubkey(&fidelity_redeem_script)?;
    let tx_out = tx
        .tx_out(proof.bond.outpoint.vout as usize)
        .map_err(|_| FidelityError::BondDoesNotExist)?;

    if tx_out.script_pubkey != derived_script_pubkey {
        return Err(WalletError::Fidelity(FidelityError::BondDoesNotExist));
    }
    // QA: A maker could advertise a larger bond amount than the output actually
    // locks, inflating its fidelity value and offer ranking. Bind the signed
    // proof amount to the real chain output before accepting the bond.
    if tx_out.value != proof.bond.amount {
        return Err(FidelityError::BondAmountMismatch {
            claimed: proof.bond.amount,
            actual: tx_out.value,
        }
        .into());
    }

    // Verify ECDSA signature
    let cert_message = Message::from_digest_slice(proof.cert_hash.as_byte_array())?;
    secp.verify_ecdsa(&cert_message, &proof.cert_sig, &proof.bond.pubkey.inner)
        .map_err(|_| FidelityError::InvalidCertSignature)?;

    Ok(())
}

#[allow(unused)]
/// Reads the locktime from a fidelity redeemscript.
fn read_locktime_from_fidelity_script(redeemscript: &ScriptBuf) -> Result<LockTime, FidelityError> {
    if let Some(Ok(Instruction::PushBytes(locktime_bytes))) = redeemscript.instructions().nth(2) {
        let mut u4slice: [u8; 4] = [0; 4];
        u4slice[..locktime_bytes.len()].copy_from_slice(locktime_bytes.as_bytes());
        Ok(LockTime::from_consensus(u32::from_le_bytes(u4slice)))
    } else {
        Err(FidelityError::WrongScriptType)
    }
}

#[allow(unused)]
/// Reads the public key from a fidelity redeemscript.
fn read_pubkey_from_fidelity_script(redeemscript: &ScriptBuf) -> Result<PublicKey, FidelityError> {
    if let Some(Ok(Instruction::PushBytes(pubkey_bytes))) = redeemscript.instructions().next() {
        Ok(PublicKey::from_slice(pubkey_bytes.as_bytes())
            .map_err(|e| FidelityError::General(e.to_string()))?)
    } else {
        Err(FidelityError::WrongScriptType)
    }
}

/// Adds a live bond's valuation to its `show-fidelity` entry. A bond whose
/// lock has ended but that is not redeemed yet is listed as expired with no
/// value, instead of failing the whole listing.
fn list_bond_valuation(
    bond_info: &mut serde_json::Value,
    valuation: Result<Amount, WalletError>,
) -> Result<(), WalletError> {
    match valuation {
        Ok(bond_value) => bond_info["bond_value"] = serde_json::json!(bond_value),
        Err(WalletError::Fidelity(FidelityError::BondLocktimeExpired)) => {
            bond_info["status"] = serde_json::json!("Expired");
            bond_info["bond_value"] = serde_json::json!(Amount::ZERO);
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// When a bond matures, as a timestamp.
///
/// A fidelity locktime is height-based everywhere else it is handled, so a
/// seconds-based one is refused rather than read as a maturity time.
fn bond_maturity_time(
    lock_time: LockTime,
    tip_height: u64,
    tip_time: u64,
) -> Result<u64, FidelityError> {
    match lock_time {
        LockTime::Blocks(blocks) => {
            // Estimated locktime from block height = [current-time + (maturity-height - block-count) * 10 * 60] sec
            let height_diff = blocks
                .to_consensus_u32()
                .checked_sub(tip_height as u32)
                .ok_or(FidelityError::BondLocktimeExpired)? as u64;

            Ok(tip_time + (height_diff * 10 * 60))
        }
        LockTime::Seconds(_) => Err(FidelityError::InvalidBondLocktime),
    }
}

/// Calculates the theoretical fidelity bond value. Refer [The OG Fidelity Bond Paper by Chris Belcher.]<https://gist.github.com/chris-belcher/87ebbcbb639686057a389acb9ab3e25b#financial-mathematics-of-joinmarket-fidelity-bonds>
fn calculate_fidelity_value(
    value: Amount,          // Bond amount in sats
    locktime: u64,          // Bond locktime timestamp
    confirmation_time: u64, // Confirmation timestamp
    current_time: u64,      // Current timestamp
) -> Amount {
    let sec_in_a_year: f64 = 60.0 * 60.0 * 24.0 * 365.2425; // Gregorian calender year length

    let interest_rate = BOND_VALUE_INTEREST_RATE;
    let lock_period_yr = ((locktime - confirmation_time) as f64) / sec_in_a_year;
    let locktime_yr = (locktime as f64) / sec_in_a_year;
    let currenttime_yr = (current_time as f64) / sec_in_a_year;

    let exp_rt_m1 = f64::exp_m1(interest_rate * lock_period_yr);
    let exp_rtl_m1 = f64::exp_m1(interest_rate * f64::max(0.0, currenttime_yr - locktime_yr));

    let timevalue = f64::max(0.0, f64::min(1.0, exp_rt_m1) - f64::min(1.0, exp_rtl_m1));

    Amount::from_sat(((value.to_sat() as f64) * timevalue).powf(BOND_VALUE_EXPONENT) as u64)
}

/// Structure describing a Fidelity Bond.
/// Fidelity Bonds are described here : <https://github.com/JoinMarket-Org/joinmarket-clientserver/blob/master/docs/fidelity-bonds.md>
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd)]
pub struct FidelityBond {
    pub(crate) outpoint: OutPoint,
    /// Fidelity Amount
    pub amount: Amount,
    /// Fidelity Locktime
    pub lock_time: LockTime,
    pub(crate) pubkey: PublicKey,
    // Height at which the bond was confirmed.
    pub(crate) conf_height: Option<u32>,
    /// Whether this bond is spent or not.
    pub(crate) is_spent: bool,
    /// The child index used in the HD derivation path `m/175'/2/<bond_index>`.
    /// Note: Fidelity bonds must only be appended to the store; they should never be removed or reordered.
    pub bond_index: u32,
    /// The raw bond transaction, kept only until confirmation so an evicted
    /// broadcast can be re-sent as-is. Rebroadcasting the identical bytes
    /// reproduces the same txid, so no replacement spending different coins
    /// can ever confirm alongside the original and double-lock funds.
    #[serde(default)]
    pub(crate) tx: Option<Transaction>,
    /// Fields a newer build wrote that this one doesn't know, written back
    /// unchanged. Never rebuild a bond through a conversion that drops them.
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, Value>,
}

/// Skips `extra`, which has no hash; equal bonds still hash equal.
impl std::hash::Hash for FidelityBond {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let Self {
            outpoint,
            amount,
            lock_time,
            pubkey,
            conf_height,
            is_spent,
            bond_index,
            tx,
            extra: _,
        } = self;
        (
            outpoint,
            amount,
            lock_time,
            pubkey,
            conf_height,
            is_spent,
            bond_index,
            tx,
        )
            .hash(state);
    }
}

impl Requires for FidelityBond {
    fn requires(&self, _out: &mut BTreeSet<&'static str>) {
        let Self {
            outpoint: _,
            amount: _,
            lock_time: _,
            pubkey: _,
            conf_height: _,
            is_spent: _,
            bond_index: _,
            tx: _,
            extra: _,
        } = self;
    }
}

impl FidelityBond {
    /// The UTXO outpoint backing this bond.
    pub fn outpoint(&self) -> OutPoint {
        self.outpoint
    }

    /// Whether the fidelity bond is spent or not
    pub fn is_spent(&self) -> bool {
        self.is_spent
    }
    /// get the reedemscript for this bond
    pub(crate) fn redeem_script(&self) -> ScriptBuf {
        fidelity_redeemscript(&self.lock_time, &self.pubkey)
    }

    /// Get the script_pubkey for this bond.
    pub(crate) fn script_pub_key(&self) -> ScriptBuf {
        redeemscript_to_scriptpubkey(&self.redeem_script()).expect("This can never panic as fidelity redeemscript template is hardcoded in a private function.")
    }

    /// Generate the bond's certificate hash.
    pub(crate) fn generate_cert_hash(
        &self,
        addr: &str,
        tweakable_point: &PublicKey,
    ) -> sha256d::Hash {
        let cert_msg_str = format!(
            "fidelity-bond-cert|{}|{}|{}|{}|{}|{}",
            self.outpoint, self.pubkey, self.lock_time, self.amount, addr, tweakable_point
        );
        let cert_msg = cert_msg_str.as_bytes();
        let mut btc_signed_msg = Vec::<u8>::new();
        btc_signed_msg.extend("\x18Bitcoin Signed Message:\n".as_bytes());
        btc_signed_msg.extend(serialize(&VarInt(cert_msg.len() as u64)));
        btc_signed_msg.extend(cert_msg);

        sha256d::Hash::hash(&btc_signed_msg)
    }

    /// Ensure this bond's funding transaction is visible to the network,
    /// returning its txid.
    ///
    /// If the original broadcast is still in the mempool or already confirmed,
    /// its txid is returned unchanged. Otherwise the transaction was evicted
    /// (e.g. while the maker was offline) and waiting for it would never
    /// succeed: the raw transaction stored at creation is rebroadcast, which
    /// reproduces the same txid, so the bond keeps its original outpoint and
    /// no replacement spending different coins can double-lock funds.
    pub fn ensure_broadcast(&self, chain: &impl Blockchain) -> Result<Txid, WalletError> {
        // Only a proven "unknown transaction" answer means eviction; any
        // other backend failure surfaces as an error instead of triggering
        // a spurious rebroadcast.
        if !chain.is_tx_unknown(&self.outpoint.txid)? {
            return Ok(self.outpoint.txid);
        }

        log::warn!(
            "Fidelity bond tx {} is not visible to the backend (evicted from mempool?); rebroadcasting",
            self.outpoint.txid
        );

        let tx = self
            .tx
            .as_ref()
            .ok_or(FidelityError::BondTransactionMissing {
                index: self.bond_index,
            })?;
        // The stored tx is this bond's, so its txid is known: the backend's
        // answer is never trusted to name what we wait on.
        let txid = self.outpoint.txid;
        let Err(error) = chain.send_raw_transaction(tx) else {
            return Ok(txid);
        };
        let refusal = broadcast_refusal(&error);
        if refusal
            .as_ref()
            .is_some_and(BroadcastRefusal::is_already_known)
        {
            return Ok(txid);
        }
        // The backend may have taken the tx despite the error reply. Only a
        // refusal of a tx it still does not know is final: resending it will
        // not change that. Anything else stays retryable.
        match (refusal, chain.is_tx_unknown(&txid)) {
            (_, Ok(false)) => {
                log::warn!("Fidelity bond tx {txid} reached the backend despite {error:?}");
                Ok(txid)
            }
            (Some(refusal), Ok(true)) => Err(FidelityError::BondBroadcastRefused {
                index: self.bond_index,
                reason: refusal.message,
            }
            .into()),
            _ => Err(error),
        }
    }
}

/// How many blocks must bury the spend of a refused bond's coin before the
/// bond counts as dead and a replacement may use unrelated coins. A shallower
/// spend can be reorged out, letting the refused bond confirm beside its
/// replacement.
pub const REFUSED_BOND_SPEND_DEPTH: u64 = 6;

/// A coin of a refused bond, as the chain reports it.
enum CoinState {
    /// In the UTXO set or the mempool, unspent.
    Unspent,
    /// Spent by a transaction [`REFUSED_BOND_SPEND_DEPTH`] blocks deep: the
    /// refused bond can never confirm.
    SpentBuried,
    /// Spent only in the mempool or in a shallow block, or its funding tx is
    /// unknown.
    Unclear,
}

/// How a new bond can be funded while refused bonds may still confirm. See
/// [`Wallet::plan_bond_replacement`].
#[derive(Debug, PartialEq)]
pub enum BondReplacement {
    /// Fund the new bond spending these coins (none: any coins).
    Spend(Vec<OutPoint>),
    /// The refused bond at this index reached the backend after all: adopt it.
    Adopt(u32),
    /// A refused bond can still confirm, but no new bond can conflict with it
    /// yet.
    Wait(String),
}

/// The backend's own answer to a broadcast it refused: Core's RPC error, or an
/// Electrum server's error reply. A timeout, a dropped connection or a server
/// fault is no such answer and says nothing about whether the transaction went
/// out.
struct BroadcastRefusal {
    code: Option<i64>,
    message: String,
}

impl BroadcastRefusal {
    /// The refusal only says the transaction is already in the mempool or a block.
    fn is_already_known(&self) -> bool {
        // RPC_VERIFY_ALREADY_IN_UTXO_SET, formerly RPC_VERIFY_ALREADY_IN_CHAIN.
        self.code == Some(-27) || {
            let message = self.message.to_ascii_lowercase();
            message.contains("already in block chain")
                || message.contains("already in mempool")
                || message.contains("already in utxo set")
                || message.contains("txn-already-in-mempool")
                || message.contains("txn-already-known")
        }
    }
}

/// JSON-RPC's internal error (-32603) and its implementation-defined server
/// errors (-32099 to -32000) report a fault in the server, not a verdict on the
/// transaction. Bitcoin Core and Electrum servers (electrs, ElectrumX, Fulcrum)
/// reject a transaction with their own codes, such as -26, 1 or 2.
fn is_server_fault(code: Option<i64>) -> bool {
    matches!(code, Some(-32603 | -32099..=-32000))
}

/// Whether `error` is the backend refusing a broadcast, not a fault.
pub(crate) fn is_broadcast_refusal(error: &WalletError) -> bool {
    broadcast_refusal(error).is_some()
}

fn broadcast_refusal(error: &WalletError) -> Option<BroadcastRefusal> {
    let refusal = match error {
        WalletError::Rpc(BitcoinRpcError::JsonRpc(JsonRpcError::Rpc(e))) => {
            Some(BroadcastRefusal {
                code: Some(i64::from(e.code)),
                message: e.message.clone(),
            })
        }
        WalletError::Electrum(electrum_client::Error::Protocol(reply)) => Some(BroadcastRefusal {
            code: reply.get("code").and_then(serde_json::Value::as_i64),
            message: reply
                .get("message")
                .and_then(serde_json::Value::as_str)
                .or_else(|| reply.as_str())
                .unwrap_or_default()
                .to_string(),
        }),
        _ => None,
    }?;
    (!is_server_fault(refusal.code)).then_some(refusal)
}

// Wallet APIs related to fidelity bonds.
impl Wallet {
    /// Get a reference to the fidelity bond store
    pub fn get_fidelity_bonds(&self) -> &Vec<FidelityBond> {
        &self.store.fidelity_bond
    }

    /// Display the fidelity bonds
    pub fn display_fidelity_bonds(&self) -> Result<String, WalletError> {
        // Only a confirmed live bond needs a valuation, so the tip is fetched
        // on the first one that does. An empty, all-spent or all-unconfirmed
        // list makes no chain call.
        let mut tip = None;
        let serialized = self
            .store
            .fidelity_bond
            .iter()
            .map(|bond| -> Result<serde_json::Value, WalletError> {
                let mut bond_info = serde_json::json!({
                        "index": bond.bond_index,
                        "outpoint": bond.outpoint.to_string(),
                        "amount": bond.amount.to_sat(),
                        "status": if bond.is_spent {"Redeemed"} else {"Live"}
                });

                if !bond.is_spent {
                    // A bond still waiting to confirm has no confirmation time
                    // to value it from.
                    if bond.conf_height.is_none() {
                        bond_info["status"] = serde_json::json!("Unconfirmed");
                        return Ok(bond_info);
                    }
                    let (tip_height, tip_time) = match tip {
                        Some(t) => t,
                        None => {
                            let t = self.chain_tip()?;
                            tip = Some(t);
                            t
                        }
                    };
                    let valuation = self.calculate_bond_value(bond, tip_height, tip_time);
                    list_bond_valuation(&mut bond_info, valuation)?;
                }

                Ok(bond_info)
            })
            .collect::<Result<Vec<serde_json::Value>, _>>()?;

        serde_json::to_string_pretty(&serialized).map_err(|e| WalletError::General(e.to_string()))
    }

    /// Whether a confirmed, unspent bond is still locked at the tip. Read from
    /// the bond records, so a failed valuation never reads as no live bond.
    pub(crate) fn has_live_fidelity_bond(&self) -> Result<bool, WalletError> {
        let mut confirmed = self
            .store
            .fidelity_bond
            .iter()
            .filter(|bond| !bond.is_spent && bond.conf_height.is_some())
            .peekable();
        if confirmed.peek().is_none() {
            return Ok(false);
        }
        let (tip_height, tip_time) = self.chain_tip()?;
        let out_of_range = |what| WalletError::General(format!("tip {what} is out of range"));
        let height =
            Height::from_consensus(u32::try_from(tip_height).map_err(|_| out_of_range("height"))?)?;
        let time =
            Time::from_consensus(u32::try_from(tip_time).map_err(|_| out_of_range("time"))?)?;
        Ok(confirmed.any(|bond| !bond.lock_time.is_satisfied_by(height, time)))
    }

    /// Get the highest value fidelity bond. Returns None, if no bond exists.
    pub fn get_highest_fidelity_index(&self) -> Result<Option<u32>, WalletError> {
        // No live bond means no valuation and no chain calls.
        if self.store.fidelity_bond.iter().all(|b| b.is_spent) {
            return Ok(None);
        }
        let (tip_height, tip_time) = self.chain_tip()?;
        Ok(self
            .store
            .fidelity_bond
            .iter()
            .filter_map(|bond| {
                let i = bond.bond_index;
                if !bond.is_spent {
                    match self.calculate_bond_value(bond, tip_height, tip_time) {
                        Ok(v) => {
                            log::info!("Fidelity Bond found | Index: {i} | Bond Value : {v}");
                            Some((i, v))
                        }
                        Err(e) => {
                            log::error!("Fidelity valuation failed for index {i}:  {e:?} ");
                            None
                        }
                    }
                } else {
                    None
                }
            })
            .max_by(|a, b| a.1.cmp(&b.1))
            .map(|(i, _)| i))
    }

    /// Runs `f` with the [`Keypair`] of the fidelity bond at `index`, erasing
    /// the key pair and the extended key it came from afterwards.
    pub(crate) fn with_fidelity_keypair<T>(
        &self,
        index: u32,
        f: impl FnOnce(&Keypair) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        let secp = Secp256k1::new();

        let derivation_path = DerivationPath::from_str(FIDELITY_DERIVATION_PATH)?;

        let child_derivation_path = derivation_path.child(ChildNumber::Normal { index });

        self.with_master_key(|mk| {
            let child = SecretXpriv(mk.derive_priv(&secp, &child_derivation_path)?);
            let mut keypair = child.0.to_keypair(&secp);
            let result = f(&keypair);
            keypair.non_secure_erase();
            result
        })
    }

    /// Derives the fidelity redeemscript from bond values at a given index.
    pub(crate) fn get_fidelity_reedemscript(&self, index: u32) -> Result<ScriptBuf, WalletError> {
        Ok(self.fidelity_bond(index)?.redeem_script())
    }

    /// The bond whose key derives at `index`. A restore can skip indexes,
    /// so a bond's place in the list is not its index.
    pub(crate) fn fidelity_bond(&self, index: u32) -> Result<&FidelityBond, WalletError> {
        self.store
            .fidelity_bond
            .iter()
            .find(|bond| bond.bond_index == index)
            .ok_or_else(|| FidelityError::BondDoesNotExist.into())
    }

    /// [`Self::fidelity_bond`], writable.
    pub(crate) fn fidelity_bond_mut(
        &mut self,
        index: u32,
    ) -> Result<&mut FidelityBond, WalletError> {
        self.store
            .fidelity_bond
            .iter_mut()
            .find(|bond| bond.bond_index == index)
            .ok_or_else(|| FidelityError::BondDoesNotExist.into())
    }

    /// Get the next fidelity bond address. If no fidelity bond is created
    /// returned address will be derived from index 0, of the [`FIDELITY_DERIVATION_PATH`]
    pub(crate) fn get_next_fidelity_address(
        &self,
        locktime: LockTime,
    ) -> Result<(u32, Address, PublicKey), WalletError> {
        let next_index = self
            .store
            .fidelity_bond
            .iter()
            .map(|bond| bond.bond_index + 1)
            .max()
            .unwrap_or(0);

        let fidelity_pubkey = PublicKey {
            compressed: true,
            inner: self.with_fidelity_keypair(next_index, |keypair| Ok(keypair.public_key()))?,
        };

        Ok((
            next_index,
            Address::p2wsh(
                fidelity_redeemscript(&locktime, &fidelity_pubkey).as_script(),
                self.store.network,
            ),
            fidelity_pubkey,
        ))
    }

    /// Current tip height and its header time. Fetched once by callers so a
    /// scan over many bonds uses the value fetched once.
    pub fn chain_tip(&self) -> Result<(u64, u64), WalletError> {
        let height = self.blockchain.get_block_count()?;
        let time = self.blockchain.header_at_height(height)?.time as u64;
        Ok((height, time))
    }

    /// Calculate the theoretical fidelity bond value.
    /// Bond value calculation is described in the document below.
    /// <https://gist.github.com/chris-belcher/87ebbcbb639686057a389acb9ab3e25b#financial-mathematics-of-joinmarket-fidelity-bonds>
    pub fn calculate_bond_value(
        &self,
        bond: &FidelityBond,
        tip_height: u64,
        tip_time: u64,
    ) -> Result<Amount, WalletError> {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("This can't error")
            .as_secs();

        // Needs no chain data, and rejects a bond we would otherwise pay a round
        // trip to value.
        let locktime = bond_maturity_time(bond.lock_time, tip_height, tip_time)?;

        let conf_height = bond.conf_height.ok_or(FidelityError::BondDoesNotExist)? as u64;
        let confirmation_time = self.blockchain.header_at_height(conf_height)?.time as u64;

        let bond_value =
            calculate_fidelity_value(bond.amount, locktime, confirmation_time, current_time);

        Ok(bond_value)
    }

    /// Create a new fidelity bond with given amount and absolute height based locktime.
    /// This function creates the fidelity transaction, signs and broadcast it.
    /// Upon confirmation it stores the fidelity information in the wallet data.
    /// Create and broadcast the fidelity bond transaction. Returns `(index, txid)`
    /// so the caller can wait for confirmation without holding the wallet lock.
    pub fn create_fidelity(
        &mut self,
        amount: Amount,
        locktime: LockTime,
        maker_address: Option<&str>,
        feerate: f64,
        change_address_type: AddressType,
    ) -> Result<(u32, Txid), WalletError> {
        self.create_bond(
            amount,
            locktime,
            maker_address,
            feerate,
            Change::New(change_address_type),
            &[],
        )
    }

    /// [`Self::create_fidelity`] spending every coin in `conflicts`, which
    /// [`Self::plan_bond_replacement`] picks from the bonds it replaces, with
    /// its change paid to `change`. A caller retrying until the backend takes
    /// a bond passes the same address each time, so refused attempts don't
    /// use up internal addresses past the restore gap.
    pub fn create_fidelity_replacing(
        &mut self,
        amount: Amount,
        locktime: LockTime,
        maker_address: Option<&str>,
        feerate: f64,
        change: &Address,
        conflicts: &[OutPoint],
    ) -> Result<(u32, Txid), WalletError> {
        self.create_bond(
            amount,
            locktime,
            maker_address,
            feerate,
            Change::To(change.clone()),
            conflicts,
        )
    }

    fn create_bond(
        &mut self,
        amount: Amount,
        locktime: LockTime,
        maker_address: Option<&str>,
        feerate: f64,
        change: Change,
        conflicts: &[OutPoint],
    ) -> Result<(u32, Txid), WalletError> {
        let (index, fidelity_addr, fidelity_pubkey) = self.get_next_fidelity_address(locktime)?;

        if !conflicts.is_empty() {
            log::info!("New fidelity bond spends {conflicts:?}, held by refused bonds");
        }
        let coins = self.select_replacement_coins(
            amount,
            feerate,
            infer_address_type(&fidelity_addr.script_pubkey()),
            conflicts,
        )?;
        let outputs = vec![(fidelity_addr, amount)];

        let op_return_data = match maker_address {
            Some(onion) => Some(self.encode_fidelity_op_return(onion, locktime)?),
            None => None,
        };

        let target = SpendTarget::Multi {
            outputs,
            op_return_data,
            change,
        };

        let tx = self.spend_coins_to(&coins, target, feerate)?;

        let bond = FidelityBond {
            outpoint: OutPoint::new(tx.compute_txid(), 0),
            amount,
            lock_time: locktime,
            pubkey: fidelity_pubkey,
            // `conf_height` is None because it can't be known before confirmation.
            conf_height: None,
            is_spent: false,
            bond_index: index,
            tx: Some(tx),
            extra: BTreeMap::new(),
        };
        let txid = self.register_and_broadcast_bond(bond)?;

        Ok((index, txid))
    }

    /// Coins for a new bond that spends every coin in `conflicts`.
    ///
    /// Coin selection keeps a transaction to one pool, seed coins or swept
    /// swap coins. When the conflicts are in a pool that cannot fund the bond,
    /// such as swept coins while new deposits land as seed coins, the rest is
    /// selected from all other coins instead, so a deposit can still fund it.
    ///
    /// That top-up deliberately breaks the one-pool rule, linking swept swap
    /// coins to seed coins on chain: the new bond must conflict with the
    /// refused one, or both can confirm, and a deposit only ever lands as a
    /// seed coin. It is the only such exception and is logged at warn.
    pub(super) fn select_replacement_coins(
        &self,
        amount: Amount,
        feerate: f64,
        bond_type: AddressType,
        conflicts: &[OutPoint],
    ) -> Result<Vec<(ListUnspentResultEntry, UTXOSpendInfo)>, WalletError> {
        let pinned = self.coin_select(amount, feerate, bond_type, Some(conflicts.to_vec()), None);
        if conflicts.is_empty() || !matches!(pinned, Err(WalletError::InsufficientFund { .. })) {
            return pinned;
        }
        let forced: Vec<_> = self
            .list_descriptor_utxo_spend_info()
            .into_iter()
            .chain(self.list_swept_incoming_swap_utxos())
            .filter(|(utxo, _)| conflicts.contains(&OutPoint::new(utxo.txid, utxo.vout)))
            .collect();
        // The conflicts pay for their own inputs; the rest covers what they
        // leave of the bond. (txid + vout + script length + sequence) * 4.
        const INPUT_BASE_WEIGHT: u64 = (32 + 4 + 1 + 4) * 4;
        let forced_value: u64 = forced.iter().map(|(utxo, _)| utxo.amount.to_sat()).sum();
        let forced_weight: u64 = forced
            .iter()
            .map(|(_, spend)| INPUT_BASE_WEIGHT + spend.estimate_witness_size() as u64)
            .sum();
        let forced_fee = (forced_weight as f64 / 4.0 * feerate).ceil() as u64;
        // When the conflicts cover the bond, the transaction and output
        // overhead is still missing: select for at least one sat so the top-up
        // pays it.
        let rest = (amount.to_sat() + forced_fee)
            .saturating_sub(forced_value)
            .max(1);
        let mut coins = self.coin_select(
            Amount::from_sat(rest),
            feerate,
            bond_type,
            None,
            Some(conflicts.to_vec()),
        )?;
        log::warn!(
            "Topping up the coins held by refused bonds with {} other coins; \
             this transaction may mix swept swap coins with seed coins",
            coins.len()
        );
        coins.extend(forced);
        Ok(coins)
    }

    /// Decides how a new bond can be funded while the bonds at `refused`,
    /// which the backend refused, may still confirm: from a peer's mempool, or
    /// once the node's minimum fee falls.
    ///
    /// The new bond must spend a coin of every refused bond that can still
    /// confirm, so at most one of them ever locks funds. It spends every free
    /// coin of each such bond, not just one: a peer that still holds a refused
    /// bond only takes a replacement paying more in absolute fee, and spending
    /// the same coins at a higher fee rate keeps it from paying less. A refused
    /// bond the backend now knows is adopted instead.
    ///
    /// A bond with a free coin is always conflicted through it, whatever its
    /// other coins show. Only a bond with no free coin is looked up on chain:
    /// it is dead, and needs no conflict, once one of the wallet's own bonds
    /// spending one of its coins (such as its replacement) is confirmed
    /// `REFUSED_BOND_SPEND_DEPTH` (6) blocks deep, or the backend proves a
    /// spend of one of its coins is that deep on the active chain (see
    /// [`Blockchain::is_spend_buried`]). A shallower or
    /// mempool spend, an unknown funding tx, or a spend the backend cannot
    /// prove, waits. So does an unspent coin the wallet
    /// does not list: the node wallet is told to abandon the refused tx, and
    /// the next sync lists the coin. When some bond's coins are all locked,
    /// reserved for a swap, or in the other coin pool (one transaction spends
    /// from one pool), funding waits too. The conflicts of a funded plan are
    /// from one pool, but [`Self::create_fidelity_replacing`] may top them up
    /// from the other one when that pool cannot fund the bond.
    pub fn plan_bond_replacement(&self, refused: &[u32]) -> Result<BondReplacement, WalletError> {
        let locked = self.list_lock_unspent();
        let free = |pool: Vec<(ListUnspentResultEntry, UTXOSpendInfo)>| -> HashSet<OutPoint> {
            pool.iter()
                .map(|(utxo, _)| OutPoint::new(utxo.txid, utxo.vout))
                .filter(|outpoint| !locked.contains(outpoint) && !self.is_swap_reserved(outpoint))
                .collect()
        };
        let regular = free(self.list_descriptor_utxo_spend_info());
        let swept = free(self.list_swept_incoming_swap_utxos());

        let mut viable = Vec::new();
        let mut hidden = Vec::new();
        let mut unclear = Vec::new();
        for bond in self.store.fidelity_bond.iter().filter(|bond| {
            refused.contains(&bond.bond_index) && !bond.is_spent && bond.conf_height.is_none()
        }) {
            // No stored tx: its coins are unknown, so nothing can conflict.
            let Some(tx) = bond.tx.as_ref() else { continue };
            if !self.blockchain.is_tx_unknown(&bond.outpoint.txid)? {
                return Ok(BondReplacement::Adopt(bond.bond_index));
            }
            let inputs: Vec<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
            if inputs
                .iter()
                .any(|i| regular.contains(i) || swept.contains(i))
            {
                viable.push((bond.bond_index, inputs));
                continue;
            }
            // No free coin. A bond of ours buried deep enough that spends one
            // of its coins, such as its own replacement, proves it dead. The
            // wallet already trusts its bonds' confirmation heights.
            let tip = self.blockchain.get_block_count()?;
            let buried = self.store.fidelity_bond.iter().filter_map(|other| {
                other
                    .conf_height
                    .filter(|height| tip + 1 >= u64::from(*height) + REFUSED_BOND_SPEND_DEPTH)
                    .map(|height| (other, height))
            });
            let replaced = buried
                .filter_map(|(other, height)| match &other.tx {
                    Some(other_tx) => Some(other_tx.clone()),
                    None => self.confirmed_bond_tx(other, height),
                })
                .any(|other_tx| {
                    other_tx
                        .input
                        .iter()
                        .any(|i| inputs.contains(&i.previous_output))
                });
            if replaced {
                continue;
            }
            // Otherwise a coin the wallet does not list is spent, or still
            // held by the node wallet for the refused tx: only the chain can
            // tell, and only a buried spend proves the bond can never confirm.
            let mut unlisted = false;
            let mut undecided = false;
            let mut dead = false;
            for input in inputs
                .iter()
                .filter(|input| !self.store.utxo_cache.contains_key(input))
            {
                match self.coin_state(input)? {
                    CoinState::Unspent => unlisted = true,
                    CoinState::SpentBuried => {
                        dead = true;
                        break;
                    }
                    CoinState::Unclear => undecided = true,
                }
            }
            if dead {
                continue;
            }
            if unlisted {
                // Core's wallet counts these coins spent by the refused tx
                // until it is abandoned. The next sync then lists them.
                self.blockchain.abandon_transaction(&bond.outpoint.txid)?;
                hidden.push(bond.bond_index);
                continue;
            }
            if undecided {
                unclear.push(bond.bond_index);
                continue;
            }
            // Its coins are listed, but locked or reserved for a swap.
            viable.push((bond.bond_index, inputs));
        }
        if !unclear.is_empty() {
            return Ok(BondReplacement::Wait(format!(
                "refused bonds {unclear:?} have no free coin, and spend coins whose spend is not \
                 {REFUSED_BOND_SPEND_DEPTH} blocks deep, or whose funding tx the backend does \
                 not know"
            )));
        }
        if !hidden.is_empty() {
            return Ok(BondReplacement::Wait(format!(
                "the wallet does not list the unspent coins of refused bonds {hidden:?} yet"
            )));
        }

        for pool in [&regular, &swept] {
            let mut coins: Vec<OutPoint> = Vec::new();
            let mut covered = true;
            for (_, inputs) in &viable {
                let mut in_pool = inputs.iter().filter(|i| pool.contains(i)).peekable();
                covered &= in_pool.peek().is_some();
                for coin in in_pool {
                    // Bonds can share a coin.
                    if !coins.contains(coin) {
                        coins.push(*coin);
                    }
                }
            }
            if covered {
                return Ok(BondReplacement::Spend(coins));
            }
        }
        let stuck: Vec<u32> = viable.iter().map(|(index, _)| *index).collect();
        Ok(BondReplacement::Wait(format!(
            "no new bond can spend a coin of each refused bond {stuck:?}: \
             their coins are locked, reserved for a swap, or split across coin pools"
        )))
    }

    /// The transaction of a bond confirmed at `height`, whose stored copy was
    /// dropped on confirmation, fetched from its block. `None` when the
    /// backend cannot serve it, which leaves the refused bond to the chain.
    fn confirmed_bond_tx(&self, bond: &FidelityBond, height: u32) -> Option<Transaction> {
        let txid = bond.outpoint.txid;
        let fetched = self
            .blockchain
            .get_block_hash(u64::from(height))
            .and_then(|block| self.blockchain.get_raw_transaction(&txid, Some(&block)));
        match fetched {
            Ok(tx) if tx.compute_txid() == txid => Some(tx),
            Ok(tx) => {
                log::warn!(
                    "Backend returned transaction {} for bond {} ({txid})",
                    tx.compute_txid(),
                    bond.bond_index
                );
                None
            }
            Err(e) => {
                log::warn!(
                    "Cannot fetch the transaction of bond {} ({txid}): {e:?}",
                    bond.bond_index
                );
                None
            }
        }
    }

    /// What the chain says about a coin of a refused bond.
    fn coin_state(&self, coin: &OutPoint) -> Result<CoinState, WalletError> {
        if self
            .blockchain
            .get_tx_out(&coin.txid, coin.vout, Some(true))?
            .is_some()
        {
            return Ok(CoinState::Unspent);
        }
        // Not unspent: spent, or its funding tx is unknown. The spend's depth
        // is read from the coin's script, so fetch its parent.
        if self.blockchain.is_tx_unknown(&coin.txid)? {
            return Ok(CoinState::Unclear);
        }
        let parent = self.blockchain.get_raw_transaction(&coin.txid, None)?;
        let Some(output) = parent.output.get(coin.vout as usize) else {
            return Ok(CoinState::Unclear);
        };
        Ok(
            if self.blockchain.is_spend_buried(
                coin,
                &output.script_pubkey,
                REFUSED_BOND_SPEND_DEPTH,
            )? {
                CoinState::SpentBuried
            } else {
                CoinState::Unclear
            },
        )
    }

    /// Saves `bond`, then broadcasts its transaction.
    ///
    /// Saving first means a funded bond output always has a record. A maker
    /// that dies mid-broadcast, or loses the backend's reply, adopts the bond
    /// on restart, or rebroadcasts it from the stored transaction, instead of
    /// losing track of it and funding a second one.
    ///
    /// The record is dropped again only when the backend refused the
    /// transaction and does not know it. When the outcome cannot be told, the
    /// record stays and the error is returned; startup then confirms the bond
    /// or rebroadcasts it.
    pub(super) fn register_and_broadcast_bond(
        &mut self,
        bond: FidelityBond,
    ) -> Result<Txid, WalletError> {
        let txid = bond.outpoint.txid;
        let index = bond.bond_index;
        let tx = bond
            .tx
            .clone()
            .ok_or(FidelityError::BondTransactionMissing { index })?;

        self.store.fidelity_bond.push(bond);
        if let Err(e) = self.save_to_disk() {
            self.store.fidelity_bond.retain(|b| b.bond_index != index);
            return Err(e);
        }

        let Err(error) = self.send_tx(&tx) else {
            return Ok(txid);
        };
        let refusal = broadcast_refusal(&error);
        if refusal
            .as_ref()
            .is_some_and(BroadcastRefusal::is_already_known)
        {
            log::info!("Fidelity bond tx {txid} was already broadcast: {error:?}");
            return Ok(txid);
        }
        match self.blockchain.is_tx_unknown(&txid) {
            Ok(false) => {
                log::warn!("Fidelity bond tx {txid} reached the backend despite {error:?}");
                Ok(txid)
            }
            Ok(true) if refusal.is_some() => {
                self.store.fidelity_bond.retain(|b| b.bond_index != index);
                if let Err(e) = self.save_to_disk() {
                    log::error!(
                        "Fidelity bond tx {txid} was refused, but dropping its record failed: {e:?}"
                    );
                }
                Err(error)
            }
            unknown => {
                log::warn!(
                    "Fidelity bond tx {txid} may have been broadcast ({error:?}, lookup {unknown:?}); \
                     keeping its record so startup confirms or rebroadcasts it"
                );
                Err(error)
            }
        }
    }

    /// Update the confirmation height of a fidelity bond after it confirms.
    /// Also drops the stored raw transaction, which is only kept as a
    /// rebroadcast fallback until confirmation, and saves the wallet file.
    pub fn update_fidelity_bond_conf_details(
        &mut self,
        index: u32,
        conf_height: u32,
    ) -> Result<(), WalletError> {
        let bond = self.fidelity_bond_mut(index)?;
        bond.conf_height = Some(conf_height);
        bond.tx = None;

        // Persist immediately: without this a stop before the next save
        // replays the rebroadcast-and-wait cycle on the next start.
        self.save_to_disk()?;

        Ok(())
    }

    /// Redeems all expired fidelity bonds in the wallet ,if found any.
    pub fn redeem_expired_fidelity_bonds(
        &mut self,
        feerate: f64,
        destination_address_type: AddressType,
    ) -> Result<(), WalletError> {
        let curr_height = self.blockchain.get_block_count()? as u32;

        let expired_bond_indices = self
            .store
            .fidelity_bond
            .iter()
            .filter(|bond| !bond.is_spent && curr_height > bond.lock_time.to_consensus_u32())
            .map(|bond| bond.bond_index)
            .collect::<Vec<_>>();

        expired_bond_indices.into_iter().try_for_each(|i| {
            log::info!("Fidelity Bond at index: {i:?} expired | Redeeming it.");
            self.redeem_fidelity(i, feerate, destination_address_type)
                .map(|_| ())
        })
    }

    /// Generate a [`FidelityProof`] for bond at a given index and a specific onion address.
    pub(crate) fn generate_fidelity_proof(
        &self,
        index: u32,
        maker_addr: &str,
    ) -> Result<FidelityProof, WalletError> {
        // Generate a fidelity bond proof from the fidelity data.
        let bond = self.fidelity_bond(index)?;
        if bond.is_spent {
            return Err(FidelityError::BondAlreadyRedeemed.into());
        }

        let (_, tweakable_point, _) = self.get_tweakable_keypair()?;

        let cert_hash = bond.generate_cert_hash(maker_addr, &tweakable_point);

        let secp = Secp256k1::new();
        let msg = Message::from_digest_slice(cert_hash.as_byte_array())?;
        let cert_sig = self.with_fidelity_keypair(index, |keypair| {
            Ok(secp.sign_ecdsa_low_r(&msg, &keypair.secret_key()))
        })?;

        let mut bond = bond.clone();
        // The stored raw transaction is a local rebroadcast fallback, not part
        // of the proof; keep it off the wire.
        bond.tx = None;

        Ok(FidelityProof {
            bond,
            cert_hash,
            cert_sig,
        })
    }

    pub(crate) fn encode_fidelity_op_return(
        &self,
        onion: &str,
        locktime: LockTime,
    ) -> Result<Box<[u8]>, WalletError> {
        let locktime_height = match locktime {
            LockTime::Blocks(h) => h.to_consensus_u32(),
            LockTime::Seconds(_) => {
                return Err(WalletError::General(
                    "fidelity locktime must be height-based".to_string(),
                ))
            }
        };

        let onion = onion.strip_suffix(".onion").unwrap_or(onion);
        let payload = format!("{onion}#{locktime_height}");
        Ok(payload.into_bytes().into_boxed_slice())
    }

    /// Rebuilds bond records from the wallet's own sends: the OP_RETURN, a hint or
    /// a backup's record gives the locktime, the seed gives the key per index.
    pub(crate) fn recover_fidelity_bonds(&mut self) -> Result<bool, WalletError> {
        // Only our own send can fund a bond; anyone can pay us a lookalike.
        let txids: HashSet<Txid> = self
            .blockchain
            .list_transactions(None, Some(i32::MAX as usize), None, Some(true))?
            .into_iter()
            .filter(|entry| {
                matches!(
                    entry.detail.category,
                    GetTransactionResultDetailCategory::Send
                )
            })
            .map(|entry| entry.info.txid)
            .collect();
        let txs = txids
            .iter()
            .map(|txid| self.blockchain.get_raw_transaction(txid, None))
            .collect::<Result<Vec<_>, _>>()?;

        let bonds = self.find_bonds(&txs)?;
        let found = !bonds.is_empty();
        for mut bond in bonds {
            bond.is_spent = self
                .blockchain
                .is_confirmed_spend(&bond.outpoint, &bond.script_pub_key())?;
            // Left unconfirmed with its tx, so maker startup fills in the height.
            self.store.fidelity_bond.push(bond);
        }
        Ok(found)
    }

    /// The bonds `txs` pay that the store lacks, in index order: each restore
    /// hint at its own index, then every announced locktime at each index,
    /// until `bond_gap` indexes in a row past the last bond find nothing.
    fn find_bonds(&self, txs: &[Transaction]) -> Result<Vec<FidelityBond>, WalletError> {
        let Some(options) = &self.store.pending_restore else {
            return Ok(Vec::new());
        };
        let mut taken: HashSet<u32> = self
            .store
            .fidelity_bond
            .iter()
            .map(|bond| bond.bond_index)
            .collect();
        let mut bonds = Vec::new();
        for hint in &options.bond_hints {
            if taken.contains(&hint.index) {
                continue;
            }
            // The CLI refuses these; skip one saved by an older build or the API.
            if hint.index >= 1 << 31 {
                log::warn!("Skipping bond hint {hint:?}: index is not below 2^31");
                continue;
            }
            match self.find_bond(hint.index, &[hint.locktime], txs)? {
                Some(bond) => {
                    taken.insert(hint.index);
                    bonds.push(bond);
                }
                None => log::warn!("Bond hint {hint:?} matches none of the wallet's sends"),
            }
        }

        let announced: Vec<LockTime> = txs
            .iter()
            .filter_map(|tx| {
                let data = extract_op_return_data(tx.output.get(1)?.script_pubkey.as_bytes())?;
                LockTime::from_height(parse_fidelity_op_return(data)?.expires_at_height).ok()
            })
            .collect();
        // Scan from 0, and past each known bond, until `bond_gap` indexes in a
        // row find nothing. A high bond only opens a gap-sized window past
        // itself; the keys between it and the low run are never derived.
        let mut starts: Vec<u32> = std::iter::once(0)
            .chain(taken.iter().map(|index| index.saturating_add(1)))
            .collect();
        starts.sort_unstable();
        let mut scanned_to = 0;
        for start in starts {
            let mut end = start.saturating_add(options.bond_gap);
            let mut index = start.max(scanned_to);
            while index < end {
                if !taken.contains(&index) {
                    if let Some(bond) = self.find_bond(index, &announced, txs)? {
                        end = end.max(index.saturating_add(1).saturating_add(options.bond_gap));
                        taken.insert(index);
                        bonds.push(bond);
                    }
                }
                index += 1;
            }
            scanned_to = scanned_to.max(end);
        }
        bonds.sort_by_key(|bond| bond.bond_index);
        Ok(bonds)
    }

    /// The first output in `txs` paying the bond at `index` with one of `lock_times`.
    fn find_bond(
        &self,
        index: u32,
        lock_times: &[LockTime],
        txs: &[Transaction],
    ) -> Result<Option<FidelityBond>, WalletError> {
        let pubkey = PublicKey {
            compressed: true,
            inner: self.with_fidelity_keypair(index, |keypair| Ok(keypair.public_key()))?,
        };
        Ok(lock_times.iter().find_map(|lock_time| {
            let script = fidelity_redeemscript(lock_time, &pubkey).to_p2wsh();
            txs.iter().find_map(|tx| {
                let vout = tx
                    .output
                    .iter()
                    .position(|out| out.script_pubkey == script)?;
                Some(FidelityBond {
                    outpoint: OutPoint::new(tx.compute_txid(), vout as u32),
                    amount: tx.output[vout].value,
                    lock_time: *lock_time,
                    pubkey,
                    conf_height: None,
                    is_spent: false,
                    bond_index: index,
                    tx: Some(tx.clone()),
                    extra: BTreeMap::new(),
                })
            })
        }))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::wallet::{api::test_support::test_wallet, BondHint, RestoreOptions};
    use bitcoin::{bip32::Xpriv, secp256k1::SecretKey, transaction::Version, NetworkKind, TxOut};
    use bitcoind::tempfile::tempdir;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    /// A proof that passes every other check, built the way a maker builds one:
    /// the bond key is derived from the tweak point at [2, bond_index].
    fn valid_proof(
        addr: &str,
        conf_height: u32,
    ) -> (
        FidelityProof,
        Transaction,
        PublicKey,
        bitcoin::bip32::ChainCode,
    ) {
        let secp = Secp256k1::new();
        let chain_code = bitcoin::bip32::ChainCode::from([7u8; 32]);
        let tweak_secret = SecretKey::from_slice(&[3u8; 32]).expect("valid secret key");
        let tweakable_point = PublicKey::new(tweak_secret.public_key(&secp));

        let xpriv = Xpriv {
            network: NetworkKind::Main,
            depth: 1,
            parent_fingerprint: Default::default(),
            child_number: ChildNumber::Hardened { index: 0 },
            private_key: tweak_secret,
            chain_code,
        };
        let bond_xpriv = xpriv
            .derive_priv(
                &secp,
                &[
                    ChildNumber::Normal { index: 2 },
                    ChildNumber::Normal { index: 0 },
                ],
            )
            .expect("derivable path");
        let bond_pubkey = PublicKey::new(bond_xpriv.private_key.public_key(&secp));

        let lock_time = LockTime::from_height(conf_height + MIN_FIDELITY_TIMELOCK)
            .expect("height based locktime");
        let amount = Amount::from_sat(100_000);
        let script_pubkey =
            redeemscript_to_scriptpubkey(&fidelity_redeemscript(&lock_time, &bond_pubkey))
                .expect("derivable scriptpubkey");
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: amount,
                script_pubkey,
            }],
        };

        let bond = FidelityBond {
            outpoint: OutPoint {
                txid: tx.compute_txid(),
                vout: 0,
            },
            amount,
            lock_time,
            pubkey: bond_pubkey,
            conf_height: Some(conf_height),
            is_spent: false,
            bond_index: 0,
            tx: None,
            extra: BTreeMap::new(),
        };

        let cert_hash = bond.generate_cert_hash(addr, &tweakable_point);
        let msg = Message::from_digest_slice(cert_hash.as_byte_array()).expect("32 byte digest");
        let cert_sig = secp.sign_ecdsa(&msg, &bond_xpriv.private_key);

        (
            FidelityProof {
                bond,
                cert_hash,
                cert_sig,
            },
            tx,
            tweakable_point,
            chain_code,
        )
    }

    #[test]
    fn a_stale_advertised_confirmation_height_still_verifies() {
        let addr = "test.onion:6102";
        let conf_height = 1_000u32;
        let (mut proof, tx, tweakable_point, chain_code) = valid_proof(addr, conf_height);
        let current_height = u64::from(conf_height) + 1;

        verify_fidelity_checks(
            &proof,
            addr,
            tx.clone(),
            current_height,
            conf_height,
            &tweakable_point,
            &chain_code,
        )
        .expect("a proof agreeing with our chain must verify");

        // A reorg remined the bond and the maker has not caught up yet. Our own
        // height is the one that counts, so this proves nothing against it.
        proof.bond.conf_height = Some(conf_height - 1);
        verify_fidelity_checks(
            &proof,
            addr,
            tx,
            current_height,
            conf_height,
            &tweakable_point,
            &chain_code,
        )
        .expect("a stale advertised height must not fail the proof");
    }

    #[test]
    fn a_forged_proof_is_named_as_forgery() {
        let addr = "test.onion:6103";
        let conf_height = 1_000u32;
        let (proof, tx, tweakable_point, chain_code) = valid_proof(addr, conf_height);
        let verify = |proof: &FidelityProof| {
            verify_fidelity_checks(
                proof,
                addr,
                tx.clone(),
                u64::from(conf_height) + 1,
                conf_height,
                &tweakable_point,
                &chain_code,
            )
        };

        // A signed outpoint naming an output the transaction does not have.
        let mut missing_output = proof.clone();
        missing_output.bond.outpoint.vout = 1;
        missing_output.cert_hash = missing_output
            .bond
            .generate_cert_hash(addr, &tweakable_point);
        assert!(matches!(
            verify(&missing_output),
            Err(WalletError::Fidelity(FidelityError::BondDoesNotExist))
        ));

        let secp = Secp256k1::new();
        let msg = Message::from_digest_slice(proof.cert_hash.as_byte_array()).unwrap();
        let mut wrong_signer = proof;
        wrong_signer.cert_sig = secp.sign_ecdsa(&msg, &SecretKey::from_slice(&[9u8; 32]).unwrap());
        assert!(matches!(
            verify(&wrong_signer),
            Err(WalletError::Fidelity(FidelityError::InvalidCertSignature))
        ));
    }

    #[test]
    fn test_fidelity_bond_value_function_behavior() {
        const EPSILON: f64 = 0.000001;
        const YEAR: f64 = 60.0 * 60.0 * 24.0 * 365.2425;

        //the function should be flat anywhere before the locktime ends
        let values = (0..4)
            .map(|y| {
                calculate_fidelity_value(
                    Amount::from_sat(100000000),
                    (6.0 * YEAR) as u64,
                    0,
                    y * (YEAR as u64),
                )
                .to_sat() as f64
            })
            .collect::<Vec<f64>>();
        let value_diff = (0..values.len() - 1)
            .map(|i| values[i + 1] - values[i])
            .collect::<Vec<f64>>();
        for v in &value_diff {
            assert!(v.abs() < EPSILON);
        }

        //after locktime, the value should go down
        let values = (0..5)
            .map(|y| {
                calculate_fidelity_value(
                    Amount::from_sat(100000000),
                    (6.0 * YEAR) as u64,
                    0,
                    (6 + y) * (YEAR as u64),
                )
                .to_sat() as f64
            })
            .collect::<Vec<f64>>();
        let value_diff = (0..values.len() - 1)
            .map(|i| values[i + 1] - values[i])
            .collect::<Vec<f64>>();
        for v in &value_diff {
            assert!(*v < 0.0);
        }

        //value of a bond goes up as the locktime goes up
        let values = (0..5)
            .map(|y| {
                calculate_fidelity_value(
                    Amount::from_sat(100000000),
                    ((y as f64) * YEAR) as u64,
                    0,
                    0,
                )
                .to_sat() as f64
            })
            .collect::<Vec<f64>>();
        let value_ratio = (0..values.len() - 1)
            .map(|i| values[i] / values[i + 1])
            .collect::<Vec<f64>>();
        let value_ratio_diff = (0..value_ratio.len() - 1)
            .map(|i| value_ratio[i] - value_ratio[i + 1])
            .collect::<Vec<f64>>();
        for v in &value_ratio_diff {
            assert!(*v < 0.0);
        }

        //value of a bond locked into the far future is constant, clamped at the value of burned coins
        let values = (0..5)
            .map(|y| {
                calculate_fidelity_value(
                    Amount::from_sat(100000000),
                    (((200 + y) as f64) * YEAR) as u64,
                    0,
                    0,
                )
                .to_sat() as f64
            })
            .collect::<Vec<f64>>();
        let value_diff = (0..values.len() - 1)
            .map(|i| values[i] - values[i + 1])
            .collect::<Vec<f64>>();
        for v in &value_diff {
            assert!(v.abs() < EPSILON);
        }
    }

    /// A fidelity locktime is height-based everywhere else: the wallet refuses to
    /// build a bond from a timestamp and verification rejects one. Valuing it has
    /// to agree, or it would read a Unix timestamp as a maturity time.
    #[test]
    fn test_bond_maturity_time_refuses_a_seconds_locktime() {
        let seconds = LockTime::from_consensus(1_700_000_000);
        assert!(matches!(seconds, LockTime::Seconds(_)));

        assert!(matches!(
            bond_maturity_time(seconds, 800_000, 1_700_000_000),
            Err(FidelityError::InvalidBondLocktime)
        ));
    }

    #[test]
    fn test_bond_maturity_time_for_a_height_locktime() {
        let tip_height = 800_000;
        let tip_time = 1_700_000_000;
        let matures_in = 144;

        let height = LockTime::from_consensus(tip_height as u32 + matures_in);
        assert!(matches!(height, LockTime::Blocks(_)));
        assert_eq!(
            bond_maturity_time(height, tip_height, tip_time).unwrap(),
            tip_time + u64::from(matures_in) * 10 * 60
        );

        // A height the chain has already passed is an expired bond, not a maturity
        // time in the past.
        let passed = LockTime::from_consensus(tip_height as u32 - 1);
        assert!(matches!(
            bond_maturity_time(passed, tip_height, tip_time),
            Err(FidelityError::BondLocktimeExpired)
        ));
    }

    #[test]
    fn test_fidelity_bond_values() {
        let value = Amount::from_btc(1.0).unwrap();
        let confirmation_time = 50_000;
        let current_time = 60_000;

        // Following is a (locktime, fidelity_value) tuple series to show how fidelity_value increases with locktimes
        let test_vectors = [
            (55000, 0), // Value is zero for expired timelocks
            (60000, 3020),
            (65000, 5117),
            (70000, 7437),
            (75000, 9940),
            (80000, 12599),
            (85000, 15395),
            (90000, 18313),
            (95000, 21344),
            (100000, 24477),
            (105000, 27706),
            (110000, 31024),
            (115000, 34426),
            (120000, 37908),
            (125000, 41465),
            (130000, 45094),
            (135000, 48792),
            (140000, 52556),
            (145000, 56383),
        ]
        .map(|(lt, val)| (lt as u64, Amount::from_sat(val)));

        for (locktime, fidelity_value) in test_vectors {
            assert_eq!(
                fidelity_value,
                calculate_fidelity_value(value, locktime, confirmation_time, current_time)
            );
        }
    }

    #[cfg(not(feature = "integration-test"))]
    const MAKER_ADDRESS: &str = "aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaea37ead.onion";
    #[cfg(feature = "integration-test")]
    const MAKER_ADDRESS: &str = "127.0.0.1:6102";

    /// A transaction paying the bond at `index`, announced as a maker does or bare.
    fn bond_tx(wallet: &Wallet, index: u32, lock_time: LockTime, announce: bool) -> Transaction {
        let pubkey = PublicKey::new(
            wallet
                .with_fidelity_keypair(index, |keypair| Ok(keypair.public_key()))
                .unwrap(),
        );
        let mut output = vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: fidelity_redeemscript(&lock_time, &pubkey).to_p2wsh(),
        }];
        if announce {
            let data = wallet
                .encode_fidelity_op_return(MAKER_ADDRESS, lock_time)
                .unwrap();
            let mut script = vec![0x6a, data.len() as u8];
            script.extend_from_slice(&data);
            output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: script.into(),
            });
        }
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output,
        }
    }

    /// A clearnet maker's bond announces its `npub`. Restore reads the
    /// locktime from it as from an onion, and a wallet restored from the same
    /// seed derives the identity the bond commits to.
    #[test]
    fn restore_finds_a_clearnet_bond_and_keeps_its_identity() {
        use nostr::nips::nip19::ToBech32;
        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let lock_time = LockTime::from_height(1000).unwrap();
        let identity = wallet.nostr_identity_keys().unwrap().public_key;
        let Ok(npub) = identity.to_bech32();

        let mut tx = bond_tx(&wallet, 1, lock_time, false);
        let data = wallet.encode_fidelity_op_return(&npub, lock_time).unwrap();
        let mut script = vec![0x6a, data.len() as u8];
        script.extend_from_slice(&data);
        tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: script.into(),
        });
        wallet.store.pending_restore = Some(RestoreOptions {
            bond_gap: 3,
            ..Default::default()
        });
        let found = wallet.find_bonds(&[tx]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].bond_index, found[0].lock_time), (1, lock_time));

        let restored = test_wallet(&dir.path().join("restored"));
        assert_eq!(restored.nostr_identity_keys().unwrap().public_key, identity);
        let other = crate::wallet::api::test_support::test_wallet_with_key(
            &dir.path().join("other"),
            bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Regtest, &[7; 32]).unwrap(),
        );
        assert_ne!(other.nostr_identity_keys().unwrap().public_key, identity);
    }

    /// Bonds at 1 and 4 leave 0, 2 and 3 empty: a gap of 3 crosses both holes,
    /// a gap of 2 stops before 4. Bare bond 9 needs a hint with its locktime,
    /// and then counts as used, so the gap reaches 12. Every lookup must then
    /// go by index, never by place in the list.
    #[test]
    fn restore_finds_bonds_past_missing_indexes_and_by_hint() {
        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let lock_time = |height| LockTime::from_height(height).unwrap();
        let txs = [
            bond_tx(&wallet, 1, lock_time(1000), true),
            bond_tx(&wallet, 4, lock_time(1001), true),
            bond_tx(&wallet, 9, lock_time(1002), false),
            bond_tx(&wallet, 12, lock_time(1003), true),
        ];
        let hint = BondHint {
            index: 9,
            locktime: lock_time(1002),
        };
        let wrong_locktime = BondHint {
            locktime: lock_time(1004),
            ..hint
        };
        for (bond_gap, bond_hints, expected) in [
            (3, vec![], vec![1, 4]),
            (2, vec![], vec![1]),
            (3, vec![wrong_locktime], vec![1, 4]),
            (3, vec![wrong_locktime, hint], vec![1, 4, 9, 12]),
            (
                3,
                vec![
                    BondHint {
                        index: 1 << 31,
                        ..hint
                    },
                    hint,
                ],
                vec![1, 4, 9, 12],
            ),
        ] {
            wallet.store.pending_restore = Some(RestoreOptions {
                bond_gap,
                bond_hints,
                ..Default::default()
            });
            let found: Vec<u32> = wallet
                .find_bonds(&txs)
                .unwrap()
                .iter()
                .map(|bond| bond.bond_index)
                .collect();
            assert_eq!(found, expected, "gap {bond_gap}");
        }
        // A matched hint far out scans only a window past itself: deriving
        // every key up to 2^30 would never finish.
        let far = 1 << 30;
        let mut far_txs = txs.to_vec();
        far_txs.push(bond_tx(&wallet, far, lock_time(1005), false));
        far_txs.push(bond_tx(&wallet, far + 2, lock_time(1006), true));
        wallet.store.pending_restore = Some(RestoreOptions {
            bond_gap: 3,
            bond_hints: vec![BondHint {
                index: far,
                locktime: lock_time(1005),
            }],
            ..Default::default()
        });
        let found: Vec<u32> = wallet
            .find_bonds(&far_txs)
            .unwrap()
            .iter()
            .map(|bond| bond.bond_index)
            .collect();
        assert_eq!(found, vec![1, 4, far, far + 2]);
        wallet.store.pending_restore = Some(RestoreOptions {
            bond_gap: 3,
            bond_hints: vec![hint],
            ..Default::default()
        });

        wallet.store.fidelity_bond = wallet.find_bonds(&txs).unwrap();
        assert!(
            wallet.find_bonds(&txs).unwrap().is_empty(),
            "a resumed restore must not add a bond twice"
        );
        assert_eq!(
            wallet.fidelity_bond(9).unwrap().outpoint,
            OutPoint::new(txs[2].compute_txid(), 0)
        );

        // Signing takes the key and the script by index, so they must agree.
        for index in [1, 4, 9, 12] {
            let script = wallet.get_fidelity_reedemscript(index).unwrap();
            let key = wallet
                .with_fidelity_keypair(index, |keypair| Ok(keypair.public_key()))
                .unwrap();
            assert_eq!(
                read_pubkey_from_fidelity_script(&script).unwrap().inner,
                key
            );
        }
        assert!(wallet.fidelity_bond(0).is_err());
        let (next, _, _) = wallet.get_next_fidelity_address(lock_time(1000)).unwrap();
        assert_eq!(next, 13, "a new bond must not reuse a recovered key");
    }

    /// An expired bond the maker has not redeemed yet is listed as expired,
    /// not as an error that hides every other bond.
    #[test]
    fn listing_marks_an_expired_bond_instead_of_failing() {
        let entry = || serde_json::json!({ "status": "Live" });

        let mut live = entry();
        list_bond_valuation(&mut live, Ok(Amount::from_sat(42))).unwrap();
        assert_eq!(live["status"], "Live");
        assert_eq!(live["bond_value"], serde_json::json!(Amount::from_sat(42)));

        let mut expired = entry();
        list_bond_valuation(
            &mut expired,
            Err(WalletError::Fidelity(FidelityError::BondLocktimeExpired)),
        )
        .unwrap();
        assert_eq!(expired["status"], "Expired");
        assert_eq!(expired["bond_value"], serde_json::json!(Amount::ZERO));

        // Anything else, such as a backend failure, still fails the listing.
        assert!(list_bond_valuation(
            &mut entry(),
            Err(WalletError::Fidelity(FidelityError::BondDoesNotExist)),
        )
        .is_err());
    }

    /// A confirmed bond whose lock has ended but that is not redeemed yet is
    /// listed as expired through the whole listing path, not just the helper.
    #[test]
    fn listing_shows_an_expired_bond() {
        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        // Every header is the regtest genesis header, which is all
        // `chain_tip` needs.
        let server = crate::wallet::blockchain::mock_electrum(|_, _| Ok(serde_json::Value::Null));
        server.set_tip(
            2_000,
            &bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
        );
        wallet.blockchain = crate::wallet::AnyBlockchain::Electrum(
            crate::wallet::Electrum::new(&crate::wallet::ElectrumConfig {
                url: server.url.clone(),
                ..Default::default()
            })
            .expect("connect to mock electrum"),
        );
        let secret = SecretKey::from_slice(&[6; 32]).unwrap();
        wallet.store.fidelity_bond.push(FidelityBond {
            outpoint: OutPoint::null(),
            amount: Amount::from_sat(50_000),
            lock_time: LockTime::from_height(1_000).unwrap(),
            pubkey: PublicKey::new(secret.public_key(&Secp256k1::new())),
            conf_height: Some(100),
            is_spent: false,
            bond_index: 0,
            tx: None,
            extra: BTreeMap::new(),
        });

        let listing: serde_json::Value =
            serde_json::from_str(&wallet.display_fidelity_bonds().unwrap()).unwrap();
        assert_eq!(listing[0]["status"], "Expired");
        assert_eq!(listing[0]["bond_value"], serde_json::json!(Amount::ZERO));
    }

    /// A bond still in the mempool is listed as unconfirmed, without a chain
    /// call: there is no confirmation time to value it from yet.
    #[test]
    fn listing_shows_an_unconfirmed_bond() {
        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let secret = SecretKey::from_slice(&[5; 32]).unwrap();
        wallet.store.fidelity_bond.push(FidelityBond {
            outpoint: OutPoint::null(),
            amount: Amount::from_sat(50_000),
            lock_time: LockTime::from_height(1_000).unwrap(),
            pubkey: PublicKey::new(secret.public_key(&Secp256k1::new())),
            conf_height: None,
            is_spent: false,
            bond_index: 0,
            tx: None,
            extra: BTreeMap::new(),
        });

        let listing: serde_json::Value =
            serde_json::from_str(&wallet.display_fidelity_bonds().unwrap()).unwrap();
        assert_eq!(listing[0]["status"], "Unconfirmed");
        assert!(listing[0].get("bond_value").is_none());
    }

    /// The calls Core's confirmed-spend lookup makes for a mined bond.
    const SPEND_LOOKUP: [&str; 3] = ["getrawtransaction", "getblockheader", "gettxout"];

    /// A Core-backed wallet with one bond its UTXO cache does not list, and the
    /// methods Core was asked. The funding is mined at height 1 when `mined`.
    /// `answer` overrides a reply; otherwise the bond's output reads as spent.
    fn wallet_with_unlisted_bond(
        path: &std::path::Path,
        mined: bool,
        answer: impl Fn(&str, &serde_json::Value) -> Option<Result<serde_json::Value, serde_json::Value>>
            + Send
            + Sync
            + 'static,
    ) -> (Wallet, Arc<Mutex<Vec<String>>>) {
        use crate::watch_tower::watcher::tests::{mock_core_rpc, Node};
        let mut wallet = test_wallet(path);
        let secret = SecretKey::from_slice(&[6; 32]).unwrap();
        let mut bond = FidelityBond {
            outpoint: OutPoint::null(),
            amount: Amount::from_sat(50_000),
            lock_time: LockTime::from_height(1_000).unwrap(),
            pubkey: PublicKey::new(secret.public_key(&Secp256k1::new())),
            conf_height: Some(1),
            is_spent: false,
            bond_index: 0,
            tx: None,
            extra: BTreeMap::new(),
        };
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([8; 32]), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: bond.amount,
                script_pubkey: bond.script_pub_key(),
            }],
        };
        bond.outpoint = OutPoint::new(funding.compute_txid(), 0);
        wallet.store.fidelity_bond.push(bond);

        let mut node = Node::default();
        node.mine(vec![]);
        if mined {
            node.mine(vec![funding]);
        }
        let address = Address::p2wsh(&ScriptBuf::new(), bitcoin::Network::Regtest).to_string();
        let (url, calls) = mock_core_rpc(move |method, params| {
            if let Some(reply) = answer(method, params) {
                return reply;
            }
            match method {
                "deriveaddresses" => Ok(serde_json::json!([address])),
                _ => node.answer(method, params),
            }
        });
        wallet.blockchain = crate::wallet::AnyBlockchain::CoreRPC(
            crate::wallet::CoreRPC::new(&crate::wallet::CoreRpcConfig {
                url,
                ..Default::default()
            })
            .unwrap(),
        );
        (wallet, calls)
    }

    /// Core's `gettxout` reply for the bond's output while it is unspent.
    fn unspent_output() -> serde_json::Value {
        serde_json::json!({
            "bestblock": "00".repeat(32),
            "confirmations": 1,
            "value": 0.0005,
            "scriptPubKey": { "asm": "", "hex": "", "type": "nonstandard" },
            "coinbase": false,
        })
    }

    /// Redeems the bond, which must succeed. Returns whether its record is
    /// spent and the next internal address index, 0 if none was handed out.
    fn redeem_bond(wallet: &mut Wallet) -> (bool, u32) {
        wallet
            .redeem_fidelity(0, crate::utill::MIN_RELAY_FEE_RATE, AddressType::P2TR)
            .unwrap();
        (
            wallet.store.fidelity_bond[0].is_spent,
            wallet.store.internal_index,
        )
    }

    /// A bond mined at height 1 whose output Core still lists stays unspent
    /// through 3 redeems. Each only looks the spend up: no address is derived
    /// and nothing is sent.
    #[test]
    fn core_never_records_an_unlisted_unspent_bond_as_spent() {
        let dir = tempdir().unwrap();
        let (mut wallet, calls) =
            wallet_with_unlisted_bond(&dir.path().join("wallet"), true, |method, _| {
                (method == "gettxout").then(|| Ok(unspent_output()))
            });

        for _ in 0..3 {
            assert_eq!(redeem_bond(&mut wallet), (false, 0));
        }
        assert_eq!(*calls.lock().unwrap(), SPEND_LOOKUP.repeat(3));
    }

    /// A bond mined at height 1 whose output Core no longer lists is recorded
    /// as spent. A second redeem asks Core nothing, and neither uses up an
    /// internal address.
    #[test]
    fn core_records_an_unlisted_bond_with_a_mined_spend_as_spent() {
        let dir = tempdir().unwrap();
        let (mut wallet, calls) =
            wallet_with_unlisted_bond(&dir.path().join("wallet"), true, |_, _| None);

        assert_eq!(redeem_bond(&mut wallet), (true, 0));
        assert_eq!(redeem_bond(&mut wallet), (true, 0));
        assert_eq!(*calls.lock().unwrap(), SPEND_LOOKUP);
    }

    /// While the bond's redeem is only in the mempool, Core's confirmed view
    /// still lists the output and the bond stays unspent. It is recorded as
    /// spent once the redeem is mined.
    #[test]
    fn core_waits_for_the_redeem_of_an_unlisted_bond_to_be_mined() {
        let dir = tempdir().unwrap();
        let redeem_mined = Arc::new(AtomicBool::new(false));
        let (mut wallet, _) = wallet_with_unlisted_bond(&dir.path().join("wallet"), true, {
            let redeem_mined = redeem_mined.clone();
            move |method, params| {
                (method == "gettxout"
                    && params[2] == serde_json::json!(false)
                    && !redeem_mined.load(Ordering::SeqCst))
                .then(|| Ok(unspent_output()))
            }
        });

        assert_eq!(redeem_bond(&mut wallet), (false, 0));
        redeem_mined.store(true, Ordering::SeqCst);
        assert_eq!(redeem_bond(&mut wallet), (true, 0));
    }

    /// Core answers `getrawtransaction` with error -32603, so the redeem
    /// returns Ok with the bond unspent. Once Core answers that the output is
    /// spent, the bond is recorded as spent.
    #[test]
    fn core_leaves_an_unlisted_bond_unspent_when_the_lookup_fails() {
        let dir = tempdir().unwrap();
        let failing = Arc::new(AtomicBool::new(true));
        let (mut wallet, _) = wallet_with_unlisted_bond(&dir.path().join("wallet"), true, {
            let failing = failing.clone();
            move |method, _| {
                (method == "getrawtransaction" && failing.load(Ordering::SeqCst)).then(|| {
                    Err(serde_json::json!({ "code": -32603, "message": "backend unavailable" }))
                })
            }
        });

        assert_eq!(redeem_bond(&mut wallet), (false, 0));
        failing.store(false, Ordering::SeqCst);
        assert_eq!(redeem_bond(&mut wallet), (true, 0));
    }

    /// Core does not know the bond's funding (`getrawtransaction` error -5) and
    /// lists no output for it. That is no proof of a spend, and the bond stays
    /// unspent.
    #[test]
    fn core_leaves_an_unlisted_bond_with_unknown_funding_unspent() {
        let dir = tempdir().unwrap();
        let (mut wallet, _) =
            wallet_with_unlisted_bond(&dir.path().join("wallet"), false, |_, _| None);

        assert_eq!(redeem_bond(&mut wallet), (false, 0));
    }
}

#[test]
fn test_fidleity_redeemscripts() {
    let test_data = [
        (
            (
                "03ffe2b8b46eb21eadc3b535e9f57054213a1775b035faba6c5b3368b3a0ab5a5c",
                15000,
            ),
            "2103ffe2b8b46eb21eadc3b535e9f57054213a1775b035faba6c5b3368b3a0ab5a5cad02983ab1",
        ),
        (
            (
                "031499764842691088897cff51efd85347dd3215912cbb8fb9b121b1da3b15bec8",
                30000,
            ),
            "21031499764842691088897cff51efd85347dd3215912cbb8fb9b121b1da3b15bec8ad023075b1",
        ),
        (
            (
                "022714334f189db14fabd3dd893bbb913b8c3ddff245f7094cdc0b24c2fabb3570",
                45000,
            ),
            "21022714334f189db14fabd3dd893bbb913b8c3ddff245f7094cdc0b24c2fabb3570ad03c8af00b1",
        ),
        (
            (
                "02145a1d2bd118edcb3fe85495192d44e1d09f75ab4f0fe98269f61ff672860dae",
                60000,
            ),
            "2102145a1d2bd118edcb3fe85495192d44e1d09f75ab4f0fe98269f61ff672860daead0360ea00b1",
        ),
    ]
    .map(|((pk, lt), script)| {
        (
            (
                PublicKey::from_str(pk).unwrap(),
                LockTime::from_height(lt).unwrap(),
            ),
            ScriptBuf::from_hex(script).unwrap(),
        )
    });

    for ((pk, lt), script) in test_data {
        assert_eq!(script, fidelity_redeemscript(&lt, &pk));
        assert_eq!(pk, read_pubkey_from_fidelity_script(&script).unwrap());
        assert_eq!(lt, read_locktime_from_fidelity_script(&script).unwrap());
    }
}

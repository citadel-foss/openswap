//! Send regular Bitcoin payments.
//!
//! This module provides functionality for managing wallet transactions, including the creation of
//! direct sends. It leverages Bitcoin Core's RPC for wallet synchronization and implements various
//! parsing mechanisms for transaction inputs and outputs.

use bitcoin::{
    absolute::LockTime, script::PushBytesBuf, transaction::Version, Address, Amount, OutPoint,
    ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use bitcoind::bitcoincore_rpc::json::ListUnspentResultEntry;

use crate::{
    utill::{fee_at_rate_sats, is_unusable_fee_rate},
    wallet::{
        api::{CoinPool, UTXOSpendInfo},
        p2tr_min_non_dust_sats, FidelityError,
    },
};

use super::{error::WalletError, AddressType, Blockchain, Wallet};

/// Represents different destination options for a transaction.
#[derive(Debug, Clone, PartialEq)]
pub enum Destination {
    /// Sweep
    Sweep(Address),
    /// Multi
    Multi {
        /// List of outputs (address, amounts)
        outputs: Vec<(Address, Amount)>,
        /// OP_RETURN data, used to create a OP_RETURN TxOut
        op_return_data: Option<Box<[u8]>>,
        /// Address type for change output (defaults to P2WPKH if None)
        change_address_type: AddressType,
    },
}

/// Where a spend's change goes.
pub(crate) enum Change {
    /// A new internal address of this type.
    New(AddressType),
    /// This address, so a spend retried until the backend takes it keeps one
    /// change address instead of using up a new one each attempt.
    To(Address),
}

/// What a spend pays: a public [`Destination`], with its change sent where
/// the caller chooses, or a crate-only exact spend.
pub(crate) enum SpendTarget {
    /// See [`Destination::Sweep`].
    Sweep(Address),
    /// See [`Destination::Multi`], with its change sent as `change` says.
    Multi {
        outputs: Vec<(Address, Amount)>,
        op_return_data: Option<Box<[u8]>>,
        change: Change,
    },
    /// Spend exactly `spend` of the inputs: `outputs` are paid, the miner gets
    /// `spend` less the outputs, and the rest of the inputs returns as change.
    /// The fee must still meet the feerate on the tx's real size.
    ExactSpend {
        outputs: Vec<(Address, Amount)>,
        spend: Amount,
        change_address_type: AddressType,
    },
}

impl From<Destination> for SpendTarget {
    fn from(destination: Destination) -> Self {
        match destination {
            Destination::Sweep(address) => SpendTarget::Sweep(address),
            Destination::Multi {
                outputs,
                op_return_data,
                change_address_type,
            } => SpendTarget::Multi {
                outputs,
                op_return_data,
                change: Change::New(change_address_type),
            },
        }
    }
}

/// Virtual size of a sweep of `inputs` coins holding `witness` witness bytes in
/// all, paying one output whose script is `spk_len` bytes. The same arithmetic
/// the sweep in [`Wallet::spend_coins_to`] prices its fee with.
pub(crate) fn sweep_vsize(inputs: usize, witness: usize, spk_len: usize) -> u64 {
    sweep_weight(inputs, witness, spk_len).div_ceil(4) as u64
}

/// Weight of a sweep with the given input witnesses and destination script.
fn sweep_weight(inputs: usize, witness: usize, spk_len: usize) -> usize {
    let varint = |n: usize| bitcoin::VarInt(n as u64).size();
    // version, input count, 41 bytes per input, output count, output, locktime
    let base = 4 + varint(inputs) + 41 * inputs + 1 + (8 + varint(spk_len) + spk_len) + 4;
    base * 4 + witness + 2
}

/// What a sweep spends, and what it leaves.
pub(crate) struct SweepPick {
    /// The coins to spend: one pool only.
    pub coins: CoinPool,
    /// Whether these coins came from the swap pool.
    pub from_swap_pool: bool,
    /// Swap coins eligible for a later sweep once no payable regular coins remain.
    pub left_behind: usize,
    /// Coins left in either pool because they cost more to spend than they
    /// hold, or because including them would leave a dust output.
    pub uneconomic: usize,
    /// Economic coins that exceed a single sweep's standard weight limit.
    pub weight_limited: usize,
}

/// Keep inputs that can add value after rounding the transaction fee.
/// An input can add as little as its weight rounded down to whole vbytes.
/// Check the actual fee on each candidate before accepting a marginal coin.
fn economic_coins(pool: CoinPool, fee_rate: f64) -> CoinPool {
    pool.into_iter()
        .filter(|(utxo, info)| {
            let min_vbytes = (41 * 4 + info.estimate_witness_size()) / 4;
            utxo.amount.to_sat() as f64 > fee_rate * min_vbytes as f64
        })
        .collect()
}

/// The output value after the same rounded fee that will be paid on the sweep.
fn sweep_value(
    inputs: usize,
    witness: usize,
    total: u64,
    fee_rate: f64,
    spk_len: usize,
) -> Option<u64> {
    fee_at_rate_sats(sweep_vsize(inputs, witness, spk_len), fee_rate)
        .and_then(|fee| total.checked_sub(fee))
}

/// Find the largest payable subset within the standard weight limit. The
/// second result counts economic coins that cannot fit in a single sweep.
fn payable_sweep_coins(
    pool: CoinPool,
    fee_rate: f64,
    spk_len: usize,
    dust: Amount,
) -> (CoinPool, usize) {
    if pool.is_empty() {
        return (pool, 0);
    }
    let max_weight = Transaction::MAX_STANDARD_WEIGHT.to_wu() as usize;
    let dust = dust.to_sat();
    let total = pool.iter().map(|(utxo, _)| utxo.amount.to_sat()).sum();
    let witness = pool
        .iter()
        .map(|(_, info)| info.estimate_witness_size())
        .sum();
    let pool_count = pool.len();
    // A marginal input can lower the output when the extra weight rounds up.
    // For these pools, examine all prefix lengths, including the full pool.
    let needs_rounding = |(utxo, info): &(ListUnspentResultEntry, UTXOSpendInfo)| {
        (utxo.amount.to_sat() as f64)
            < fee_rate * (41 * 4 + info.estimate_witness_size()).div_ceil(4) as f64
    };
    let marginal = pool.iter().any(needs_rounding);
    if !marginal
        && sweep_weight(pool_count, witness, spk_len) <= max_weight
        && sweep_value(pool_count, witness, total, fee_rate, spk_len)
            .is_some_and(|value| value >= dust)
    {
        return (pool, 0);
    }

    // The two spendable script types have fixed but different input weights.
    // For a given number of inputs of either type, its highest-value prefix
    // covers every other choice of those same input counts.
    let first_weight = pool[0].1.estimate_witness_size();
    let (mut first, mut second): (CoinPool, CoinPool) = pool
        .into_iter()
        .partition(|(_, info)| info.estimate_witness_size() == first_weight);
    let second_weight = second
        .first()
        .map_or(0, |(_, info)| info.estimate_witness_size());
    let prefix_sums = |coins: &mut CoinPool| {
        coins.sort_unstable_by_key(|(utxo, _)| std::cmp::Reverse(utxo.amount));
        let mut sums = vec![0];
        for (utxo, _) in coins {
            sums.push(sums.last().unwrap() + utxo.amount.to_sat());
        }
        sums
    };
    let first_sums = prefix_sums(&mut first);
    let second_sums = prefix_sums(&mut second);
    let first_full = first
        .iter()
        .take_while(|coin| !needs_rounding(coin))
        .count();
    let second_full = second
        .iter()
        .take_while(|coin| !needs_rounding(coin))
        .count();

    let mut best = None;
    let mut max_fit = 0;
    for (first_count, &first_total) in first_sums.iter().enumerate() {
        let first_witness = first_count * first_weight;
        if sweep_weight(first_count, first_witness, spk_len) > max_weight {
            break;
        }
        // Within a CompactSize width and a weight remainder, adding four
        // economic inputs cannot reduce the output. Only 1- and 3-byte
        // counts can fit within the standard transaction weight.
        for (lower, upper) in [(1usize, 252usize), (253, u16::MAX as usize)] {
            if first_count > upper {
                continue;
            }
            let min_second = lower.saturating_sub(first_count);
            let max_second = second.len().min(upper - first_count);
            if min_second > max_second {
                continue;
            }
            let min_weight = sweep_weight(
                first_count + min_second,
                first_witness + min_second * second_weight,
                spk_len,
            );
            if min_weight > max_weight {
                continue;
            }
            // Beyond the first input count in this band, every additional
            // input adds its weight and leaves the CompactSize width fixed.
            let fit = min_second + (max_weight - min_weight) / (41 * 4 + second_weight);
            let max_second = max_second.min(fit);
            max_fit = max_fit.max(first_count + max_second);

            let candidates = if marginal {
                max_second - min_second + 1
            } else {
                4
            };
            for second_count in (min_second..=max_second).rev().take(candidates) {
                let count = first_count + second_count;
                let witness = first_witness + second_count * second_weight;
                let total = first_total + second_sums[second_count];
                if let Some(value) = sweep_value(count, witness, total, fee_rate, spk_len)
                    .filter(|&value| value >= dust)
                {
                    // Price the marginal tail together. Fractional inputs
                    // can pay for each other even when one rounds up alone.
                    let base_first = first_count.min(first_full);
                    let base_second = second_count.min(second_full);
                    let base_count = base_first + base_second;
                    if base_count > 0 && base_count < count {
                        let base_value = sweep_value(
                            base_count,
                            base_first * first_weight + base_second * second_weight,
                            first_sums[base_first] + second_sums[base_second],
                            fee_rate,
                            spk_len,
                        );
                        if base_value.is_some_and(|base| value < base) {
                            continue;
                        }
                    }
                    let candidate = (count, value, first_count, second_count);
                    if best.is_none_or(|best| candidate > best) {
                        best = Some(candidate);
                    }
                }
            }
        }
    }

    match best {
        Some((_, _, first_count, second_count)) => {
            let coins = first
                .into_iter()
                .take(first_count)
                .chain(second.into_iter().take(second_count))
                .collect();
            (coins, pool_count - max_fit)
        }
        None => (Vec::new(), 0),
    }
}

/// Picks the pool a sweep spends. Regular coins go first and swap coins never
/// go with them, but only a pool that can pay for a non-dust output is chosen:
/// a dust-sized regular coin must not stop the swap coins from leaving. Coins
/// that cost more than they hold are left out of the sweep.
pub(crate) fn pick_sweep_pool(
    regular: CoinPool,
    swap: CoinPool,
    fee_rate: f64,
    spk_len: usize,
    dust: Amount,
) -> Result<SweepPick, WalletError> {
    let spendable = regular.len() + swap.len();
    if spendable == 0 {
        return Err(WalletError::General(
            "No spendable coins in the wallet".to_string(),
        ));
    }
    let regular = economic_coins(regular, fee_rate);
    let swap = economic_coins(swap, fee_rate);
    let (regular, regular_weight_limited) = payable_sweep_coins(regular, fee_rate, spk_len, dust);
    let (swap, swap_weight_limited) = payable_sweep_coins(swap, fee_rate, spk_len, dust);
    let weight_limited = regular_weight_limited + swap_weight_limited;
    let skipped = spendable - regular.len() - swap.len() - weight_limited;

    if !regular.is_empty() {
        Ok(SweepPick {
            coins: regular,
            from_swap_pool: false,
            left_behind: swap.len(),
            uneconomic: skipped,
            weight_limited,
        })
    } else if !swap.is_empty() {
        Ok(SweepPick {
            coins: swap,
            from_swap_pool: true,
            left_behind: 0,
            uneconomic: skipped,
            weight_limited,
        })
    } else {
        Err(WalletError::General(format!(
            "The wallet's {spendable} spendable coin(s) are too small to send to this address at {fee_rate} sat/vB"
        )))
    }
}

impl Wallet {
    /// API to perform spending from wallet UTXOs, including descriptor coins and swap coins.
    ///
    /// The caller needs to specify a list of UTXO data and their corresponding `spend_info`.
    /// These can be extracted using various `list_utxo_*` Wallet APIs.
    ///
    /// ### Note
    /// This function should not be used to spend Fidelity Bonds or contract UTXOs
    /// (e.g., Hashlock or Timelock contracts). These UTXOs will be automatically skipped
    /// and not considered when creating the transaction.
    ///
    /// ### Behavior
    /// - If [Destination::Sweep] is used, the function creates a transaction for the maximum possible
    ///   value to the specified Address.
    /// - If [Destination::Multi] is used, a custom value is sent, and any remaining funds
    ///   are held in a change address, if applicable.
    pub fn spend_from_wallet(
        &mut self,
        feerate: f64,
        destination: Destination,
        coins_to_spend: &[(ListUnspentResultEntry, UTXOSpendInfo)],
    ) -> Result<Transaction, WalletError> {
        log::info!("Creating Direct-Spend from Wallet.");

        let mut coins = Vec::<(ListUnspentResultEntry, UTXOSpendInfo)>::new();

        for coin in coins_to_spend {
            // filter all contract and fidelity utxos.
            if let UTXOSpendInfo::FidelityBondCoin { .. }
            | UTXOSpendInfo::HashlockContract { .. }
            | UTXOSpendInfo::TimelockContract { .. } = coin.1
            {
                log::warn!("Skipping Fidelity Bond or Contract UTXO.");
                continue;
            } else {
                coins.push(coin.to_owned());
            }
        }

        let tx = self.spend_coins(&coins, destination, feerate)?;

        Ok(tx)
    }

    /// Redeem a Fidelity Bond.
    /// This function creates a spending transaction from the fidelity bond, signs and broadcasts it,
    /// and marks the bond as spent.
    ///
    /// A bond missing from the wallet's UTXO list is not redeemed. It is marked as spent only if
    /// the backend shows a confirmed spend, and otherwise left for a later call.
    pub fn redeem_fidelity(
        &mut self,
        idx: u32,
        feerate: f64,
        destination_address_type: AddressType,
    ) -> Result<(), WalletError> {
        let bond = self.fidelity_bond(idx)?;

        if bond.is_spent {
            log::info!("Fidelity bond already spent.");
            return Ok(());
        }

        let expired_fidelity_spend_info = UTXOSpendInfo::FidelityBondCoin {
            index: idx,
            input_value: bond.amount,
        };

        // Find utxo corresponding to expired fidelity bond.
        let utxo = self
            .list_fidelity_spend_info()
            .into_iter()
            .find(|(_, spend_info)| *spend_info == expired_fidelity_spend_info)
            .map(|(utxo, _)| utxo);

        let utxo = match utxo {
            Some(utxo) => utxo,
            None => {
                // The cached UTXO list can be stale, so only a confirmed spend marks the
                // bond. A lookup error is only logged, because returning it would stop
                // `redeem_expired_fidelity_bonds` before the other expired bonds.
                let outpoint = bond.outpoint;
                match self
                    .blockchain
                    .is_confirmed_spend(&outpoint, &bond.script_pub_key())
                {
                    Ok(true) => {
                        log::info!("Fidelity bond already spent.");
                        self.fidelity_bond_mut(idx)?.is_spent = true;
                    }
                    Ok(false) => log::warn!(
                        "Fidelity bond {} is not in the UTXO list and has no confirmed spend",
                        outpoint
                    ),
                    Err(e) => log::warn!(
                        "Could not check whether fidelity bond {} is spent: {:?}",
                        outpoint,
                        e
                    ),
                }

                return Ok(());
            }
        };

        let change_addr = &self.get_next_internal_addresses(1, destination_address_type)?[0];
        let destination = Destination::Sweep(change_addr.clone());

        let tx = self.spend_coins(&[(utxo, expired_fidelity_spend_info)], destination, feerate)?;
        let txid = self.send_tx(&tx)?;

        log::info!("Fidelity redeem transaction broadcasted. txid: {txid}");

        // No need to wait for confirmation as that will delay the rpc call. Just send back the txid.

        // mark is_spent
        self.fidelity_bond_mut(idx)?.is_spent = true;

        Ok(())
    }

    /// Creates a [`Transaction`] spending given UTXOs to a [`Destination`] with fee calculated from `feerate`.
    pub fn spend_coins(
        &mut self,
        coins: &[(ListUnspentResultEntry, UTXOSpendInfo)],
        destination: Destination,
        feerate: f64,
    ) -> Result<Transaction, WalletError> {
        self.spend_coins_to(coins, destination.into(), feerate)
    }

    /// [`Self::spend_coins`] to any [`SpendTarget`], including an exact spend.
    pub(crate) fn spend_coins_to(
        &mut self,
        coins: &[(ListUnspentResultEntry, UTXOSpendInfo)],
        target: SpendTarget,
        feerate: f64,
    ) -> Result<Transaction, WalletError> {
        // Set the Anti-Fee-Snipping locktime
        let current_height = self.blockchain.get_block_count()?;
        let lock_time = LockTime::from_height(current_height as u32)?;

        let mut tx = Transaction {
            version: Version::TWO,
            lock_time,
            input: vec![],
            output: vec![],
        };

        let mut total_input_value = Amount::ZERO;
        let mut total_witness_size = 0;
        for (utxo_data, spend_info) in coins {
            match spend_info {
                UTXOSpendInfo::SeedCoin { .. } | UTXOSpendInfo::SweptCoin { .. } => {
                    tx.input.push(TxIn {
                        previous_output: OutPoint::new(utxo_data.txid, utxo_data.vout),
                        sequence: Sequence::ZERO,
                        witness: Witness::new(),
                        script_sig: ScriptBuf::new(),
                    });
                    total_witness_size += spend_info.estimate_witness_size();
                    total_input_value += utxo_data.amount;
                }
                UTXOSpendInfo::IncomingSwapCoin { .. } | UTXOSpendInfo::OutgoingSwapCoin { .. } => {
                    tx.input.push(TxIn {
                        previous_output: OutPoint::new(utxo_data.txid, utxo_data.vout),
                        sequence: Sequence::ZERO,
                        witness: Witness::new(),
                        script_sig: ScriptBuf::new(),
                    });
                    total_witness_size += spend_info.estimate_witness_size();
                    total_input_value += utxo_data.amount;
                }
                UTXOSpendInfo::FidelityBondCoin { index, input_value } => {
                    let bond = self.fidelity_bond(*index)?;
                    if bond.is_spent {
                        return Err(FidelityError::BondAlreadyRedeemed.into());
                    }

                    tx.input.push(TxIn {
                        previous_output: bond.outpoint,
                        sequence: Sequence::ZERO,
                        script_sig: ScriptBuf::new(),
                        witness: Witness::new(),
                    });
                    total_witness_size += spend_info.estimate_witness_size();
                    total_input_value += *input_value;
                }
                UTXOSpendInfo::TimelockContract {
                    swapcoin_multisig_redeemscript,
                    input_value,
                } => {
                    let outgoing_swap_coin = self
                        .find_outgoing_swapcoin_by_multisig(swapcoin_multisig_redeemscript)
                        .ok_or_else(|| {
                            WalletError::General(
                                "outgoing swapcoin not found in wallet store".to_string(),
                            )
                        })?;
                    let timelock = outgoing_swap_coin.get_timelock().ok_or_else(|| {
                        WalletError::General("outgoing swapcoin has no timelock".to_string())
                    })?;
                    tx.input.push(TxIn {
                        previous_output: OutPoint {
                            txid: outgoing_swap_coin.contract_tx.compute_txid(),
                            vout: 0,
                        },
                        sequence: Sequence(timelock),
                        witness: Witness::new(),
                        script_sig: ScriptBuf::new(),
                    });
                    total_witness_size += spend_info.estimate_witness_size();
                    total_input_value += *input_value;
                }
                UTXOSpendInfo::HashlockContract {
                    swapcoin_multisig_redeemscript,
                    input_value,
                } => {
                    let incoming_swap_coin = self
                        .find_incoming_swapcoin_by_multisig(swapcoin_multisig_redeemscript)
                        .ok_or_else(|| {
                            WalletError::General(
                                "incoming swapcoin not found in wallet store".to_string(),
                            )
                        })?;
                    tx.input.push(TxIn {
                        previous_output: OutPoint {
                            txid: incoming_swap_coin.contract_tx.compute_txid(),
                            vout: 0,
                        },
                        sequence: Sequence::ZERO,
                        witness: Witness::new(),
                        script_sig: ScriptBuf::new(),
                    });
                    total_witness_size += spend_info.estimate_witness_size();
                    total_input_value += *input_value;
                }
            }
        }

        // Reject unusable rates up front: below the floor never relays, and
        // non-finite would collapse to a zero rate at conversion.
        if is_unusable_fee_rate(feerate) {
            return Err(WalletError::General(format!(
                "feerate {feerate} sat/vB must be finite and at least the 1 sat/vB relay floor"
            )));
        }

        let exact_spend = matches!(target, SpendTarget::ExactSpend { .. });
        match target {
            SpendTarget::Sweep(addr) => {
                // Send Max Amount case
                let txout = TxOut {
                    script_pubkey: addr.script_pubkey(),
                    value: Amount::ZERO, // Temp Value
                };
                tx.output.push(txout);
                let base_size = tx.base_size();
                let vsize = (base_size * 4 + total_witness_size + 2).div_ceil(4); // base * 4 + witness size + marker + flag

                // An absurdly high feerate overflows the fee amount, so the
                // conversion fails instead of panicking.
                let fee = fee_at_rate_sats(vsize as u64, feerate)
                    .map(Amount::from_sat)
                    .ok_or_else(|| {
                        WalletError::General(format!(
                            "fee at {feerate} sat/vB overflows for a {vsize} vB transaction"
                        ))
                    })?;

                tx.output[0].value = sweep_output_value(
                    total_input_value,
                    fee,
                    addr.script_pubkey().minimal_non_dust(),
                )?;
            }
            SpendTarget::Multi {
                outputs,
                op_return_data,
                change,
            } => {
                let total_output_value = output_total(outputs.iter().map(|(_, amount)| *amount))?;
                for (address, amount) in outputs {
                    let txout = TxOut {
                        script_pubkey: address.script_pubkey(),
                        value: amount,
                    };
                    tx.output.push(txout);
                }
                if let Some(data) = op_return_data {
                    let mut push_bytes = PushBytesBuf::new();
                    push_bytes.extend_from_slice(&data).map_err(|_| {
                        WalletError::General(
                            "Failed to add OP_RETURN data to transaction output".to_owned(),
                        )
                    })?;
                    let op_return_script = ScriptBuf::new_op_return(&push_bytes);
                    let txout = TxOut {
                        script_pubkey: op_return_script,
                        value: Amount::ZERO,
                    };
                    tx.output.push(txout);
                }
                let internal_spk = match change {
                    Change::New(address_type) => {
                        self.get_next_internal_addresses(1, address_type)?[0].script_pubkey()
                    }
                    Change::To(address) => address.script_pubkey(),
                };
                let minimal_nondust = internal_spk.minimal_non_dust();

                let mut tx_wchange = tx.clone();
                tx_wchange.output.push(TxOut {
                    value: Amount::ZERO, // Adjusted later
                    script_pubkey: internal_spk.clone(),
                });

                let base_wchange = tx_wchange.base_size();
                let vsize_wchange = (base_wchange * 4 + total_witness_size + 2).div_ceil(4); // base * 4 + witness size + marker + flag

                // Honor the caller's feerate here too; a fixed hardcoded fee
                // strands every ordinary send and funding tx in a busy mempool.
                let fee_wchange = fee_at_rate_sats(vsize_wchange as u64, feerate)
                    .map(Amount::from_sat)
                    .ok_or_else(|| {
                        WalletError::General(format!(
                            "fee at {feerate} sat/vB overflows for a {vsize_wchange} vB transaction"
                        ))
                    })?;

                let remaining_wchange =
                    if let Some(diff) = total_input_value.checked_sub(total_output_value) {
                        if let Some(diff) = diff.checked_sub(fee_wchange) {
                            diff
                        } else {
                            return Err(WalletError::InsufficientFund {
                                available: total_input_value.to_sat(),
                                required: total_output_value
                                    .to_sat()
                                    .saturating_add(fee_wchange.to_sat()),
                            });
                        }
                    } else {
                        return Err(WalletError::InsufficientFund {
                            available: total_input_value.to_sat(),
                            required: total_output_value
                                .to_sat()
                                .saturating_add(fee_wchange.to_sat()),
                        });
                    };

                if let Some(change) = change_output(remaining_wchange, minimal_nondust) {
                    tx.output.push(TxOut {
                        script_pubkey: internal_spk,
                        value: change,
                    });
                } else {
                    log::info!(
                        "Remaining change {} sats is below dust threshold. Skipping change output. (fee: {} sats)",
                        remaining_wchange.to_sat(),
                        fee_wchange.to_sat()
                    );
                }
            }
            SpendTarget::ExactSpend {
                outputs,
                spend,
                change_address_type,
            } => {
                let total_output_value = output_total(outputs.iter().map(|(_, amount)| *amount))?;
                for (address, amount) in outputs {
                    tx.output.push(TxOut {
                        script_pubkey: address.script_pubkey(),
                        value: amount,
                    });
                }
                let change = exact_spend_change(total_input_value, total_output_value, spend)?;
                if change > Amount::ZERO {
                    let internal_spk = self.get_next_internal_addresses(1, change_address_type)?[0]
                        .script_pubkey();
                    tx.output.push(TxOut {
                        script_pubkey: internal_spk,
                        value: change,
                    });
                }
            }
        }

        self.sign_transaction(&mut tx, coins.iter().map(|(_, usi)| usi.clone()))?;

        // The actual fee is the difference between the sum of output amounts from the total input amount
        let total_output_value = tx
            .output
            .iter()
            .map(|txo| txo.value)
            .try_fold(Amount::ZERO, |acc, val| acc.checked_add(val))
            .expect("output amount summation overflowed");
        let actual_fee = total_input_value - total_output_value;
        let tx_size = tx.weight().to_vbytes_ceil();
        let actual_feerate = actual_fee.to_sat() as f32 / tx_size as f32;

        log::info!(
            "Created tx, txid: {} | Size: {} vB | Fee: {} sats | Feerate: {:.2} sat/vB",
            tx.compute_txid(),
            tx_size,
            actual_fee.to_sat(),
            actual_feerate
        );

        if exact_spend {
            check_exact_spend_fee(actual_fee, tx_size, feerate)?;
        }

        if actual_feerate < feerate as f32 {
            log::warn!(
                "Actual feerate {:.2} sat/vB is below requested {:.2} sat/vB",
                actual_feerate,
                feerate
            );
        }

        Ok(tx)
    }
}

/// The single output a sweep leaves after its fee. Refuses one below the
/// output script's dust limit, a zero output included: no node relays it.
fn sweep_output_value(
    total_input: Amount,
    fee: Amount,
    dust_limit: Amount,
) -> Result<Amount, WalletError> {
    let value = total_input
        .checked_sub(fee)
        .ok_or(WalletError::InsufficientFund {
            available: total_input.to_sat(),
            required: fee.to_sat(),
        })?;
    if value < dust_limit {
        return Err(WalletError::General(format!(
            "sweep leaves {} sats after a {} sat fee, below the {} sat dust limit",
            value.to_sat(),
            fee.to_sat(),
            dust_limit.to_sat()
        )));
    }
    Ok(value)
}

/// Change worth an output: at least the change script's dust limit, which is
/// the smallest value that is not dust. Smaller change goes to the miner.
fn change_output(remaining: Amount, dust_limit: Amount) -> Option<Amount> {
    (remaining >= dust_limit).then_some(remaining)
}

/// The change an exact spend returns. Refuses outputs above `spend`, inputs
/// below it, and dust change, which cannot go to the miner without spending
/// more than `spend`. Dust is checked against P2TR, the highest-dust change
/// type, so the caller can refuse before deriving a change address.
fn exact_spend_change(
    total_input: Amount,
    total_output: Amount,
    spend: Amount,
) -> Result<Amount, WalletError> {
    if total_output > spend {
        return Err(WalletError::General(format!(
            "outputs of {} sats exceed the exact spend of {} sats",
            total_output.to_sat(),
            spend.to_sat()
        )));
    }
    let change = total_input
        .checked_sub(spend)
        .ok_or(WalletError::InsufficientFund {
            available: total_input.to_sat(),
            required: spend.to_sat(),
        })?;
    if change > Amount::ZERO && change.to_sat() < p2tr_min_non_dust_sats() {
        return Err(WalletError::General(format!(
            "exact spend leaves {} sats of change, below the dust limit",
            change.to_sat()
        )));
    }
    Ok(change)
}

/// An exact spend fixes its fee up front, so a fee model below the real size
/// would underpay; refuse it rather than broadcast it.
fn check_exact_spend_fee(fee: Amount, tx_size: u64, feerate: f64) -> Result<(), WalletError> {
    let required = fee_at_rate_sats(tx_size, feerate).ok_or_else(|| {
        WalletError::General(format!(
            "fee at {feerate} sat/vB overflows for a {tx_size} vB transaction"
        ))
    })?;
    if fee.to_sat() < required {
        return Err(WalletError::General(format!(
            "exact spend pays {} sats, below the {required} sats a {tx_size} vB tx needs at {feerate} sat/vB",
            fee.to_sat()
        )));
    }
    Ok(())
}

/// The sum of a spend's output amounts, refused when it overflows.
fn output_total(amounts: impl IntoIterator<Item = Amount>) -> Result<Amount, WalletError> {
    amounts.into_iter().try_fold(Amount::ZERO, |total, amount| {
        total
            .checked_add(amount)
            .ok_or_else(|| WalletError::General("output amount overflow".to_string()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        wallet::{test_wallet, AnyBlockchain, BackendConfig, CoreRpcConfig},
        watch_tower::watcher::tests::mock_core_rpc,
    };
    use bitcoin::{hashes::Hash, Network, Txid};

    const fn sats(n: u64) -> Amount {
        Amount::from_sat(n)
    }

    fn coin(n: u8, amount: u64, info: UTXOSpendInfo) -> (ListUnspentResultEntry, UTXOSpendInfo) {
        use bitcoin::hashes::Hash;
        (
            ListUnspentResultEntry {
                txid: bitcoin::Txid::from_slice(&[n; 32]).unwrap(),
                vout: 0,
                address: None,
                label: None,
                redeem_script: None,
                witness_script: None,
                script_pub_key: ScriptBuf::new(),
                amount: sats(amount),
                confirmations: 1,
                spendable: true,
                solvable: true,
                descriptor: None,
                safe: true,
            },
            info,
        )
    }

    fn seed(n: u8, amount: u64) -> (ListUnspentResultEntry, UTXOSpendInfo) {
        coin(
            n,
            amount,
            UTXOSpendInfo::SeedCoin {
                path: "m/0/0".into(),
                input_value: sats(amount),
                address_type: AddressType::P2TR,
            },
        )
    }

    fn swept(n: u8, amount: u64) -> (ListUnspentResultEntry, UTXOSpendInfo) {
        coin(
            n,
            amount,
            UTXOSpendInfo::SweptCoin {
                path: "m/0/1".into(),
                input_value: sats(amount),
                address_type: AddressType::P2TR,
            },
        )
    }

    /// A P2TR script is 34 bytes; 330 sats is its dust limit.
    const P2TR_SPK: usize = 34;
    const DUST: Amount = sats(330);

    fn amounts(pool: &CoinPool) -> Vec<u64> {
        pool.iter().map(|(utxo, _)| utxo.amount.to_sat()).collect()
    }

    /// The size the sweep prices its fee with must be the size of the
    /// transaction it builds, for any number of inputs.
    #[test]
    fn sweep_vsize_is_the_size_of_the_sweep() {
        use bitcoin::{absolute::LockTime, transaction::Version};
        let witness_each = 66; // a P2TR key-path spend
        for inputs in [1usize, 3, 252, 300] {
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: (0..inputs)
                    .map(|_| TxIn {
                        previous_output: OutPoint::null(),
                        sequence: Sequence::ZERO,
                        witness: Witness::new(),
                        script_sig: ScriptBuf::new(),
                    })
                    .collect(),
                output: vec![TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes(vec![0; P2TR_SPK]),
                }],
            };
            let expected = (tx.base_size() * 4 + witness_each * inputs + 2).div_ceil(4) as u64;
            assert_eq!(
                sweep_vsize(inputs, witness_each * inputs, P2TR_SPK),
                expected,
                "{inputs} inputs"
            );
        }
    }

    /// A dust-sized regular coin must not be picked alone while swap coins
    /// that can leave exist: at 2 sat/vB it cannot pay for an output.
    #[test]
    fn a_regular_pool_too_small_to_send_does_not_block_the_swap_coins() {
        let pick = pick_sweep_pool(
            vec![seed(1, 400)],
            vec![swept(2, 100_000)],
            2.0,
            P2TR_SPK,
            DUST,
        )
        .unwrap();
        assert_eq!(amounts(&pick.coins), [100_000]);
        assert_eq!(pick.left_behind, 0);
        assert_eq!(pick.uneconomic, 1, "the 400 sat coin stays and is counted");
    }

    #[test]
    fn regular_coins_go_first_and_report_the_swap_coins_left() {
        let pick = pick_sweep_pool(
            vec![seed(1, 50_000), seed(2, 70_000)],
            vec![swept(3, 100_000)],
            2.0,
            P2TR_SPK,
            DUST,
        )
        .unwrap();
        assert_eq!(amounts(&pick.coins), [50_000, 70_000]);
        assert_eq!(pick.left_behind, 1);
        assert_eq!(pick.uneconomic, 0);
    }

    /// A coin worth less than its own input fee only lowers what arrives.
    #[test]
    fn a_coin_that_costs_more_than_it_holds_is_left_out() {
        // A P2TR input is 58 vB: 580 sats at 10 sat/vB.
        let pick = pick_sweep_pool(
            vec![seed(1, 500), seed(2, 50_000)],
            Vec::new(),
            10.0,
            P2TR_SPK,
            DUST,
        )
        .unwrap();
        assert_eq!(amounts(&pick.coins), [50_000]);
        assert_eq!(pick.uneconomic, 1);
    }

    /// Pricing each input in whole vbytes would drop all 200 coins at once: a
    /// P2TR input is 57.5 vB, 1,150 sats at 20 sat/vB, and 1,160 rounded up.
    /// Together they are worth sweeping.
    #[test]
    fn coins_are_priced_by_their_exact_weight_not_a_rounded_vbyte() {
        let coins: CoinPool = (0..200).map(|n| seed(n as u8, 1_159)).collect();
        let pick = pick_sweep_pool(coins, Vec::new(), 20.0, P2TR_SPK, DUST).unwrap();
        assert_eq!(pick.coins.len(), 200);
        assert_eq!(pick.uneconomic, 0);
    }

    #[test]
    fn marginal_input_pays_for_itself_after_rounding_the_sweep_fee() {
        let pick = pick_sweep_pool(
            vec![seed(1, 1_850), seed(2, 1_850), seed(3, 1_150)],
            vec![swept(4, 100_000)],
            20.0,
            P2TR_SPK,
            DUST,
        )
        .unwrap();
        assert_eq!(amounts(&pick.coins), [1_850, 1_850, 1_150]);
        assert_eq!(pick.left_behind, 1);
        assert_eq!(pick.uneconomic, 0);
        assert_eq!(sweep_value(3, 3 * 66, 4_850, 20.0, P2TR_SPK), Some(330));
    }

    #[test]
    fn marginal_input_stays_when_it_reduces_the_output() {
        for value in [1_150, 1_151] {
            let pick = pick_sweep_pool(
                vec![seed(1, 50_000), seed(2, value)],
                Vec::new(),
                20.0,
                P2TR_SPK,
                DUST,
            )
            .unwrap();
            assert_eq!(amounts(&pick.coins), [50_000]);
            assert_eq!(pick.uneconomic, 1);
        }
    }

    #[test]
    fn payable_regular_subset_takes_priority_over_swap_coins() {
        let pick = pick_sweep_pool(
            vec![seed(1, 2_550), seed(2, 1_151)],
            vec![swept(3, 100_000)],
            20.0,
            P2TR_SPK,
            DUST,
        )
        .unwrap();
        assert_eq!(amounts(&pick.coins), [2_550]);
        assert_eq!(pick.left_behind, 1);
        assert_eq!(pick.uneconomic, 1);
    }

    #[test]
    fn payable_subset_can_cross_an_input_count_encoding_boundary() {
        // 252 inputs leave exactly 330 sats. The 253rd adds one sat of
        // fractional value but expands the input count from 1 to 3 bytes.
        let mut coins: CoinPool = (0..252).map(|n| seed(n as u8, 1_151)).collect();
        coins[0] = seed(0, 2_309);
        coins.push(seed(252, 1_151));
        let pick = pick_sweep_pool(coins, Vec::new(), 20.0, P2TR_SPK, DUST).unwrap();
        assert_eq!(pick.coins.len(), 252);
        assert_eq!(pick.uneconomic, 1);
    }

    #[test]
    fn oversized_sweep_leaves_coins_for_another_transaction() {
        let coins = (0..1_739)
            .map(|vout| {
                let (mut utxo, info) = seed(1, 10_000);
                utxo.vout = vout;
                (utxo, info)
            })
            .collect();
        let pick = pick_sweep_pool(coins, Vec::new(), 1.0, P2TR_SPK, DUST).unwrap();
        assert_eq!(pick.coins.len(), 1_738);
        assert_eq!(pick.weight_limited, 1);
        assert_eq!(pick.uneconomic, 0);
        let max_weight = Transaction::MAX_STANDARD_WEIGHT.to_wu() as usize;
        assert!(sweep_weight(1_738, 1_738 * 66, P2TR_SPK) <= max_weight);
        assert!(sweep_weight(1_739, 1_739 * 66, P2TR_SPK) > max_weight);
    }

    #[test]
    fn a_wallet_with_nothing_to_send_says_why() {
        let none = pick_sweep_pool(Vec::new(), Vec::new(), 2.0, P2TR_SPK, DUST)
            .err()
            .unwrap();
        assert!(format!("{:?}", none).contains("No spendable coins"));

        let small = pick_sweep_pool(vec![seed(1, 400)], vec![swept(2, 300)], 2.0, P2TR_SPK, DUST)
            .err()
            .unwrap();
        assert!(
            format!("{:?}", small).contains("too small to send"),
            "{:?}",
            small
        );
    }

    /// A wallet under `dir` whose backend answers the block height, all a
    /// spend asks it before the outputs are summed.
    fn wallet_with_a_tip(dir: &std::path::Path) -> Wallet {
        let (url, _) = mock_core_rpc(|method, _| match method {
            "getblockcount" => Ok(serde_json::json!(105)),
            _ => Err(serde_json::json!({"code": -1, "message": "unexpected call"})),
        });
        let mut wallet = test_wallet(&dir.join("wallet"));
        wallet.blockchain = AnyBlockchain::from_config(&BackendConfig::CoreRpc(CoreRpcConfig {
            url,
            ..Default::default()
        }))
        .unwrap();
        wallet
    }

    /// Two outputs of `u64::MAX / 2 + 1` sats sum to `u64::MAX + 1`: both a
    /// Multi spend and an exact spend refuse it instead of panicking.
    #[test]
    fn a_spend_whose_outputs_overflow_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut wallet = wallet_with_a_tip(dir.path());
        let address = Address::p2wsh(&ScriptBuf::new(), Network::Regtest);
        let outputs = vec![(address.clone(), sats(u64::MAX / 2 + 1)); 2];

        let multi = SpendTarget::Multi {
            outputs: outputs.clone(),
            op_return_data: None,
            change: Change::To(address),
        };
        let result = wallet.spend_coins_to(&[], multi, 1.0);
        assert!(matches!(result, Err(WalletError::General(e)) if e == "output amount overflow"));

        let exact = SpendTarget::ExactSpend {
            outputs,
            spend: Amount::ZERO,
            change_address_type: AddressType::P2WPKH,
        };
        let result = wallet.spend_coins_to(&[], exact, 1.0);
        assert!(matches!(result, Err(WalletError::General(e)) if e == "output amount overflow"));
    }

    /// One output of `u64::MAX - 10` sats fits, but adding the change-path fee
    /// (over 10 sats at 1 sat/vB) does not: the error reports `u64::MAX` as
    /// required, with no inputs and with inputs 5 sats above the output.
    #[test]
    fn a_shortfall_whose_fee_overflows_reports_a_saturated_amount() {
        let dir = tempfile::tempdir().unwrap();
        let mut wallet = wallet_with_a_tip(dir.path());
        let address = Address::p2wsh(&ScriptBuf::new(), Network::Regtest);
        let input = sats(u64::MAX - 5);
        let coin = (
            ListUnspentResultEntry {
                txid: Txid::all_zeros(),
                vout: 0,
                address: None,
                label: None,
                redeem_script: None,
                witness_script: None,
                script_pub_key: ScriptBuf::new(),
                amount: input,
                confirmations: 1,
                spendable: true,
                solvable: true,
                descriptor: None,
                safe: true,
            },
            UTXOSpendInfo::SeedCoin {
                path: "m/0/0".into(),
                input_value: input,
                address_type: AddressType::P2WPKH,
            },
        );

        // No inputs: the output alone exceeds them. With the coin: the inputs
        // cover the output but not the fee. Each has its own error site.
        for (coins, held) in [(vec![], 0), (vec![coin], u64::MAX - 5)] {
            let target = SpendTarget::Multi {
                outputs: vec![(address.clone(), sats(u64::MAX - 10))],
                op_return_data: None,
                change: Change::To(address.clone()),
            };
            let result = wallet.spend_coins_to(&coins, target, 1.0);
            assert!(matches!(
                result,
                Err(WalletError::InsufficientFund { available, required })
                    if available == held && required == u64::MAX
            ));
        }
    }

    #[test]
    fn sweep_refuses_a_dust_or_empty_output() {
        // 330 sats is the P2TR dust limit.
        let dust = sats(330);
        assert_eq!(
            sweep_output_value(sats(1_000), sats(670), dust).unwrap(),
            dust
        );
        for fee in [sats(671), sats(1_000)] {
            let result = sweep_output_value(sats(1_000), fee, dust);
            assert!(matches!(result, Err(WalletError::General(e)) if e.contains("dust")));
        }
        assert!(matches!(
            sweep_output_value(sats(1_000), sats(1_001), dust),
            Err(WalletError::InsufficientFund { .. })
        ));
    }

    #[test]
    fn change_at_the_dust_limit_is_kept() {
        let dust = sats(294);
        assert_eq!(change_output(sats(294), dust), Some(sats(294)));
        assert_eq!(change_output(sats(293), dust), None);
    }

    #[test]
    fn exact_spend_refuses_outputs_above_the_spend() {
        let result = exact_spend_change(sats(10_000), sats(9_001), sats(9_000));
        assert!(matches!(result, Err(WalletError::General(e)) if e.contains("exceed")));
    }

    #[test]
    fn exact_spend_refuses_inputs_below_the_spend() {
        let result = exact_spend_change(sats(8_999), sats(8_800), sats(9_000));
        assert!(matches!(result, Err(WalletError::InsufficientFund { .. })));
    }

    #[test]
    fn exact_spend_refuses_dust_change() {
        // 329 sats is one below the P2TR dust limit.
        let result = exact_spend_change(sats(9_329), sats(8_800), sats(9_000));
        assert!(matches!(result, Err(WalletError::General(e)) if e.contains("dust")));
    }

    #[test]
    fn exact_spend_with_no_change() {
        let change = exact_spend_change(sats(9_000), sats(8_800), sats(9_000)).unwrap();
        assert_eq!(change, Amount::ZERO);
    }

    #[test]
    fn exact_spend_with_the_smallest_change() {
        let change = exact_spend_change(sats(9_330), sats(8_800), sats(9_000)).unwrap();
        assert_eq!(change, sats(330));
    }

    #[test]
    fn exact_spend_refuses_a_fee_below_the_real_size() {
        // A 154 vB tx at 2 sat/vB needs 308 sats.
        assert!(check_exact_spend_fee(sats(307), 154, 2.0).is_err());
        assert!(check_exact_spend_fee(sats(308), 154, 2.0).is_ok());
    }
}

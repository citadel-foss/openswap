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
    wallet::{api::UTXOSpendInfo, p2tr_min_non_dust_sats, FidelityError},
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

        // The caller selected these coins earlier, maybe under another guard:
        // a swap may have claimed one since, or a broadcast spent it. Checked
        // after the filter, since skipped fidelity and contract coins stay locked.
        if let Some(held) = coins
            .iter()
            .map(|(utxo, _)| OutPoint::new(utxo.txid, utxo.vout))
            .find(|outpoint| {
                self.is_swap_reserved(outpoint)
                    || self.locked_utxos.contains(outpoint)
                    || self.pending_sends.contains_key(outpoint)
            })
        {
            return Err(WalletError::General(format!(
                "coin {held} is reserved by a swap or already spent; select coins again"
            )));
        }

        let tx = self.spend_coins(&coins, destination, feerate)?;

        Ok(tx)
    }

    /// Redeem a Fidelity Bond.
    /// This function creates a spending transaction from the fidelity bond, signs and broadcasts it.
    /// Returns the txid of the spending tx, and mark the bond as spent.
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

        let change_addr = &self.get_next_internal_addresses(1, destination_address_type)?[0];
        let destination = Destination::Sweep(change_addr.clone());

        // Find utxo corresponding to expired fidelity bond.
        let utxo = self
            .list_fidelity_spend_info()
            .into_iter()
            .find(|(_, spend_info)| *spend_info == expired_fidelity_spend_info)
            .map(|(utxo, _)| utxo);

        let utxo = match utxo {
            Some(utxo) => utxo,
            None => {
                // If no UTXO is found for the expired fidelity bond, it means the bond was already spent,
                // but its `redeemed` flag was never updated. This is a known issue where the redemption
                // transaction was broadcasted, but the flag remained unset.
                // As a temporary fix, we mark the bond as redeemed and exit gracefully.
                log::info!("Fidelity bond already spent.");

                self.fidelity_bond_mut(idx)?.is_spent = true;

                return Ok(());
            }
        };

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
                let mut total_output_value = Amount::ZERO;
                for (address, amount) in outputs {
                    total_output_value += amount;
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
                                required: (total_output_value + fee_wchange).to_sat(),
                            });
                        }
                    } else {
                        return Err(WalletError::InsufficientFund {
                            available: total_input_value.to_sat(),
                            required: (total_output_value + fee_wchange).to_sat(),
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
                let mut total_output_value = Amount::ZERO;
                for (address, amount) in outputs {
                    total_output_value =
                        total_output_value.checked_add(amount).ok_or_else(|| {
                            WalletError::General("output amount overflow".to_string())
                        })?;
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

#[cfg(test)]
mod tests {
    use super::*;

    const fn sats(n: u64) -> Amount {
        Amount::from_sat(n)
    }

    /// A direct spend refuses a coin a swap reserved after the caller selected
    /// it, and one already spent by our own broadcast.
    #[test]
    fn direct_spend_refuses_coins_held_elsewhere() {
        use crate::wallet::{api::test_support::test_wallet, AddressType, UTXOSpendInfo};
        use bitcoin::{hashes::Hash, ScriptBuf, Txid};

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let coin = |n: u8| {
            let entry = ListUnspentResultEntry {
                txid: Txid::from_byte_array([n; 32]),
                vout: 0,
                address: None,
                label: None,
                redeem_script: None,
                witness_script: None,
                script_pub_key: ScriptBuf::new(),
                amount: sats(100_000),
                confirmations: 1,
                spendable: true,
                solvable: true,
                descriptor: None,
                safe: true,
            };
            let info = UTXOSpendInfo::SeedCoin {
                path: "m/84'/1'/0'/0/0".to_string(),
                input_value: sats(100_000),
                address_type: AddressType::P2WPKH,
            };
            (entry, info)
        };
        let outpoint = |n: u8| OutPoint::new(Txid::from_byte_array([n; 32]), 0);
        // Any address will do: the check runs before the output is used.
        let to = Destination::Sweep(Address::p2wsh(&ScriptBuf::new(), bitcoin::Network::Regtest));
        let refused = |result: Result<Transaction, WalletError>| matches!(result, Err(WalletError::General(e)) if e.contains("select coins again"));

        wallet.reserve_swap_locks("swap", &[outpoint(1)]);
        assert!(refused(wallet.spend_from_wallet(
            1.0,
            to.clone(),
            &[coin(1)]
        )));

        wallet.lock_utxos(&[outpoint(2)]);
        assert!(refused(wallet.spend_from_wallet(
            1.0,
            to.clone(),
            &[coin(2)]
        )));

        wallet.hold_for_send(&[outpoint(4)], Txid::from_byte_array([9; 32]));
        assert!(refused(wallet.spend_from_wallet(
            1.0,
            to.clone(),
            &[coin(4)]
        )));

        // A locked fidelity bond is skipped, not refused, so the free coin next
        // to it passes the check and reaches the block-height query that
        // `spend_coins` makes for the locktime; this wallet's backend is offline,
        // so that query, and nothing earlier, is what fails.
        wallet.lock_utxos(&[outpoint(5)]);
        let bond = (
            coin(5).0,
            UTXOSpendInfo::FidelityBondCoin {
                index: 0,
                input_value: sats(100_000),
            },
        );
        let result = wallet.spend_from_wallet(1.0, to, &[bond, coin(3)]);
        assert!(
            matches!(result, Err(WalletError::Rpc(_))),
            "free coin should fail only at the backend, got {:?}",
            result
        );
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
    fn sync_releases_only_settled_send_inputs() {
        use crate::wallet::{api::test_support::test_wallet, AddressType, UTXOSpendInfo};
        use bitcoin::{hashes::Hash, ScriptBuf, Txid};

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let outpoint = |n: u8| OutPoint::new(Txid::from_byte_array([n; 32]), 0);
        let send = Txid::from_byte_array([9; 32]);
        let entry = ListUnspentResultEntry {
            txid: outpoint(2).txid,
            vout: 0,
            address: None,
            label: None,
            redeem_script: None,
            witness_script: None,
            script_pub_key: ScriptBuf::new(),
            amount: sats(100_000),
            confirmations: 1,
            spendable: true,
            solvable: true,
            descriptor: None,
            safe: true,
        };
        let info = UTXOSpendInfo::SeedCoin {
            path: "m/84'/1'/0'/0/0".to_string(),
            input_value: sats(100_000),
            address_type: AddressType::P2WPKH,
        };
        // Coin 1 left the synced cache; coin 2 is still cached and the offline
        // backend cannot say whether the send is known, as a lagging one can't.
        wallet.store.utxo_cache.insert(outpoint(2), (entry, info));
        wallet.hold_for_send(&[outpoint(1), outpoint(2)], send);
        // Past the broadcast, so the cached coin reaches the backend query,
        // whose failure must keep it held.
        wallet.broadcast_returned(&send);

        wallet.release_settled_sends();
        assert!(!wallet.pending_sends.contains_key(&outpoint(1)));
        assert!(wallet.list_lock_unspent().contains(&outpoint(2)));

        // A wallet-lock rebuild must not drop a held send.
        wallet.locked_utxos.clear();
        assert!(wallet.list_lock_unspent().contains(&outpoint(2)));
    }

    #[test]
    fn answers_read_without_the_wallet_settle_only_returned_sends() {
        use crate::wallet::{api::test_support::test_wallet, AddressType, UTXOSpendInfo};
        use bitcoin::{hashes::Hash, ScriptBuf, Txid};
        use std::collections::HashSet;

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let outpoint = |n: u8| OutPoint::new(Txid::from_byte_array([n; 32]), 0);
        let cache = |wallet: &mut Wallet, n: u8| {
            let entry = ListUnspentResultEntry {
                txid: outpoint(n).txid,
                vout: 0,
                address: None,
                label: None,
                redeem_script: None,
                witness_script: None,
                script_pub_key: ScriptBuf::new(),
                amount: sats(100_000),
                confirmations: 1,
                spendable: true,
                solvable: true,
                descriptor: None,
                safe: true,
            };
            let info = UTXOSpendInfo::SeedCoin {
                path: "m/84'/1'/0'/0/0".to_string(),
                input_value: sats(100_000),
                address_type: AddressType::P2WPKH,
            };
            wallet.store.utxo_cache.insert(outpoint(n), (entry, info));
        };
        let (returned, in_flight) = (
            Txid::from_byte_array([8; 32]),
            Txid::from_byte_array([9; 32]),
        );
        cache(&mut wallet, 1);
        cache(&mut wallet, 2);
        cache(&mut wallet, 3);
        wallet.hold_for_send(&[outpoint(1), outpoint(2)], returned);
        wallet.broadcast_returned(&returned);
        wallet.hold_for_send(&[outpoint(3)], in_flight);

        // One probe per returned send, none for one still broadcasting.
        let probes = wallet.sends_to_probe();
        assert_eq!(
            probes.iter().map(|hold| hold.txid).collect::<Vec<_>>(),
            vec![returned]
        );

        // Answers gathered outside the wallet cannot free a send still in
        // flight, even if the backend called it unknown.
        let in_flight_hold = *wallet.pending_sends.get(&outpoint(3)).unwrap();
        let mut unknown: HashSet<_> = probes.iter().copied().collect();
        unknown.insert(in_flight_hold);
        wallet.settle_sends(&unknown);
        assert_eq!(wallet.list_lock_unspent(), vec![outpoint(3)]);

        // A retry that signs the same tx is a new hold: the answer about the
        // first one, arriving late, must not free it.
        wallet.hold_for_send(&[outpoint(1), outpoint(2)], returned);
        wallet.broadcast_returned(&returned);
        wallet.settle_sends(&probes.into_iter().collect());
        let mut held = wallet.list_lock_unspent();
        held.sort();
        let mut expected = vec![outpoint(1), outpoint(2), outpoint(3)];
        expected.sort();
        assert_eq!(held, expected);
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

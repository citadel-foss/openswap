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

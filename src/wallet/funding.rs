//! Various mechanisms of creating the swap funding transactions.
//!
//! This module contains routines for creating funding transactions within a wallet. It leverages
//! Bitcoin Core's RPC methods for wallet interactions, including `walletcreatefundedpsbt`

use std::collections::HashSet;

use bitcoin::{Address, Amount, OutPoint, Transaction};
use bitcoind::bitcoincore_rpc::bitcoincore_rpc_json::ListUnspentResultEntry;

use crate::{
    protocol::ProtocolVersion,
    utill::{fee_at_rate_sats, funding_fee_policy_sats, funding_tx_vsize},
    wallet::min_contract_value_sats,
};

use super::Wallet;

use super::{
    error::WalletError,
    spend::{Change, SpendTarget},
    AddressType,
};

#[derive(Debug)]
pub struct CreateFundingTxesResult {
    pub funding_txes: Vec<Transaction>,
    pub payment_output_positions: Vec<u32>,
    pub total_miner_fee: u64,
}

/// One planned funding transaction: the UTXOs that fund it and the value it sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitPlan {
    pub utxos: Vec<OutPoint>,
    pub value: Amount,
}

/// Split `total` across up to `max_splits` funding txs from one pool, trying
/// `max_splits` down to 1 and taking the first that fits. Each split takes the
/// fewest UTXOs, ties broken toward the smallest total so later splits keep
/// coins they can combine. A split count is retried with the plain greedy
/// fill (see [`smallest_cover`]) before a lower one, as that fill can leave a
/// later split the coins the last-slot cover took. Each split's UTXOs cover its value plus the fee, or
/// with `exact_change`, plus that change margin alone: an exact spend already
/// pays its fee from the value. Empty only when the pool cannot cover the spend.
pub(crate) fn plan_funding_splits(
    pool_utxos: &[(OutPoint, Amount)],
    total: Amount,
    max_splits: u32,
    max_input_budget: u32,
    fee_rate: f64,
    min_split: u64,
    exact_change: Option<u64>,
) -> Vec<SplitPlan> {
    let mut sorted = pool_utxos.to_vec();
    // Ties broken by outpoint so equal-value UTXOs plan identically every time.
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));

    for k in (1..=max_splits).rev() {
        for close_last_slot in [true, false] {
            if let Some(plan) = plan_with_k(
                &sorted,
                total.to_sat(),
                k,
                max_input_budget,
                fee_rate,
                min_split,
                exact_change,
                close_last_slot,
            ) {
                return plan;
            }
        }
    }
    Vec::new()
}

#[allow(clippy::too_many_arguments)]
fn plan_with_k(
    pool_desc: &[(OutPoint, Amount)],
    total: u64,
    k: u32,
    max_input_budget: u32,
    fee_rate: f64,
    min_split: u64,
    exact_change: Option<u64>,
    close_last_slot: bool,
) -> Option<Vec<SplitPlan>> {
    // This also floors every split: `(total - assigned) / splits_left` stays at
    // or above `min_split` for the whole loop, so no per-split check runs.
    if k == 0 || total < u64::from(k) * min_split {
        return None;
    }
    let mut remaining = pool_desc.to_vec();
    let mut plans = Vec::new();
    let mut assigned = 0u64;

    for i in 0..k {
        let splits_left = k - i;
        let target = (total - assigned) / u64::from(splits_left);

        // What the split's UTXOs must cover: value + the real fee, which the
        // wallet pays on top regardless of any reimbursement policy. An exact
        // spend pays the fee from the value, so it needs only the change margin.
        let need = |inputs: usize| -> Option<u64> {
            match exact_change {
                Some(change) => target.checked_add(change),
                None => fee_at_rate_sats(funding_tx_vsize(inputs), fee_rate)
                    .and_then(|fee| target.checked_add(fee)),
            }
        };

        // Fewest inputs first, then the smallest covering total: grabbing a
        // bigger coin than needed can strand the exact coins a later split
        // must combine to reach its own target.
        let budget = (max_input_budget as usize).min(remaining.len());
        // The n largest UTXOs bound what any n inputs can cover (the pool is
        // sorted descending); below `need` the cover search cannot succeed,
        // so skip its rescan of the pool.
        let mut top_sum = Vec::with_capacity(remaining.len());
        let mut sum = 0u64;
        for (_, value) in &remaining {
            sum = sum.saturating_add(value.to_sat());
            top_sum.push(sum);
        }
        let mut picked = (1..=budget).find_map(|n| {
            need(n).and_then(|need| {
                if top_sum[n - 1] < need {
                    return None;
                }
                smallest_cover(&remaining, n, need, close_last_slot)
            })
        });

        // Over-budget inputs are only acceptable for the 1-split fallback;
        // elsewhere a lower k gets a chance first.
        if picked.is_none() && k == 1 {
            let mut covered = 0u64;
            let mut positions = Vec::new();
            for (pos, (_, value)) in remaining.iter().enumerate() {
                if need(positions.len()).is_none_or(|need| covered >= need) {
                    break;
                }
                covered += value.to_sat();
                positions.push(pos);
            }
            if need(positions.len()).is_some_and(|need| covered >= need) {
                picked = Some(positions);
            }
        }

        // Remove highest index first so the lower positions stay valid.
        let mut positions = picked?;
        positions.sort_unstable();
        let mut utxos = Vec::with_capacity(positions.len());
        for pos in positions.into_iter().rev() {
            utxos.push(remaining.remove(pos).0);
        }

        plans.push(SplitPlan {
            utxos,
            value: Amount::from_sat(target),
        });
        assigned += target;
    }
    Some(plans)
}

/// Indices into `pool_desc` of the `n` UTXOs with the smallest total value
/// that still covers `need`; `pool_desc` is sorted by value, descending.
/// Exact for 1-2 inputs, greedy above — exact min-sum is exponential.
/// `close_last_slot` lets the greedy fill's last pick close the gap with a
/// larger coin (see below); without it the fill is the plain greedy.
fn smallest_cover(
    pool_desc: &[(OutPoint, Amount)],
    n: usize,
    need: u64,
    close_last_slot: bool,
) -> Option<Vec<usize>> {
    let m = pool_desc.len();
    if m < n {
        return None;
    }
    if n == 1 {
        // Descending order: the last sufficient entry is the smallest.
        return pool_desc
            .iter()
            .rposition(|(_, value)| value.to_sat() >= need)
            .map(|pos| vec![pos]);
    }
    if n == 2 {
        // Two-pointer over ascending values (indices read back to front).
        let value = |i: usize| pool_desc[m - 1 - i].1.to_sat();
        let (mut lo, mut hi) = (0, m - 1);
        let mut best = None;
        while lo < hi {
            let sum = value(lo) + value(hi);
            if sum >= need {
                if best.is_none_or(|(b, _, _)| sum < b) {
                    best = Some((sum, lo, hi));
                }
                hi -= 1;
            } else {
                lo += 1;
            }
        }
        return best.map(|(_, lo, hi)| vec![m - 1 - lo, m - 1 - hi]);
    }
    // Greedy fill: the largest coin within the remaining deficit, else the
    // smallest coin above it. On the last slot a coin below the deficit can
    // only end the fill short, so it takes the smallest coin above the
    // deficit instead.
    let mut chosen: Vec<usize> = Vec::with_capacity(n);
    // Membership mask: a linear `chosen.contains` on every candidate makes the
    // fill quadratic in the pool, and the pool is unbounded for the taker.
    let mut taken = vec![false; m];
    let mut covered = 0u64;
    for slot in 0..n {
        let deficit = need - covered;
        let above = || {
            (0..m)
                .filter(|i| !taken[*i])
                .rfind(|i| pool_desc[*i].1.to_sat() > deficit)
        };
        let pick = match (0..m)
            .filter(|i| !taken[*i])
            .find(|i| pool_desc[*i].1.to_sat() <= deficit)
        {
            Some(i) if close_last_slot && slot + 1 == n && pool_desc[i].1.to_sat() < deficit => {
                above()
            }
            Some(i) => Some(i),
            None => above(),
        }?;
        covered += pool_desc[pick].1.to_sat();
        taken[pick] = true;
        chosen.push(pick);
        if covered >= need {
            return Some(chosen);
        }
    }
    None
}

/// Miner fee a funding tx with `inputs` inputs really costs at `fee_rate`.
fn funding_fee(inputs: usize, fee_rate: f64) -> Result<u64, WalletError> {
    fee_at_rate_sats(funding_tx_vsize(inputs), fee_rate)
        .ok_or_else(|| WalletError::General("funding fee arithmetic overflow".to_string()))
}

/// Rejects when the plan costs the maker more above the taker's input budget
/// than the hop earns. A split is reimbursed for its own input count, or its
/// `declared` one on a re-plan, capped at the budget; the rest is the maker's.
fn check_over_budget_spend(
    plan: &[SplitPlan],
    declared: Option<&[usize]>,
    max_input_budget: u32,
    fee_rate: f64,
    swap_fee_sats: u64,
) -> Result<(), WalletError> {
    if declared.is_some_and(|declared| declared.len() != plan.len()) {
        return Err(WalletError::General(
            "the guard needs one declared input count per split".to_string(),
        ));
    }
    let mut over_budget = 0u64;
    for (i, split) in plan.iter().enumerate() {
        let inputs = split.utxos.len();
        let priced = declared
            .map_or(inputs, |declared| declared[i])
            .clamp(1, (max_input_budget as usize).max(1));
        let extra = funding_fee(inputs, fee_rate)?
            .checked_sub(funding_fee(priced, fee_rate)?)
            .ok_or_else(|| WalletError::General("funding fee arithmetic underflow".to_string()))?;
        over_budget = over_budget
            .checked_add(extra)
            .ok_or_else(|| WalletError::General("funding fee arithmetic overflow".to_string()))?;
    }
    if over_budget > swap_fee_sats {
        return Err(WalletError::General(format!(
            "funding plan spends {over_budget} sats above the taker's input budget, \
             exceeding the {swap_fee_sats} sats this hop earns"
        )));
    }
    Ok(())
}

/// Maker forwarding nets the taker-reimbursed fee out of each planned split's
/// value, priced at `priced_inputs[i]` inputs for split `i`: its own count at
/// admission, the declared one on a re-plan. The taker's own hop skips this.
pub fn net_policy_fees(
    plan: &mut [SplitPlan],
    priced_inputs: &[usize],
    max_input_budget: u32,
    fee_rate: f64,
    protocol: ProtocolVersion,
) -> Result<(), WalletError> {
    if priced_inputs.len() != plan.len() {
        return Err(WalletError::General(
            "netting needs one priced input count per split".to_string(),
        ));
    }
    // Every split becomes a contract, so none may fall below the contract floor.
    let min_split = min_contract_value_sats(protocol, fee_rate)
        .ok_or_else(|| WalletError::General("contract floor cannot be priced".to_string()))?;
    for (split, &inputs) in plan.iter_mut().zip(priced_inputs) {
        let fee = funding_fee_policy_sats(inputs, max_input_budget, fee_rate)
            .ok_or_else(|| WalletError::General("funding fee arithmetic overflow".to_string()))?;
        let value = split
            .value
            .to_sat()
            .checked_sub(fee)
            .filter(|value| *value >= min_split)
            .ok_or_else(|| {
                WalletError::General("funding fee pushes a split below the minimum".to_string())
            })?;
        split.value = Amount::from_sat(value);
    }
    Ok(())
}

/// Fits a re-plan to the input counts the taker was charged for: split `i`
/// of the result spends at least `declared[i]` inputs and is netted at that
/// count. Splits pair by size; a short one takes the smallest spare coins of
/// its own pool that pay for their own input, so the split stays fundable
/// even where the declared count exceeds the reimbursed budget.
pub fn fit_declared_shape(
    mut fresh: Vec<SplitPlan>,
    declared: &[usize],
    pools: [Vec<(OutPoint, Amount)>; 2],
    max_input_budget: u32,
    fee_rate: f64,
    swap_fee_sats: u64,
    protocol: ProtocolVersion,
) -> Result<Vec<SplitPlan>, WalletError> {
    if fresh.len() != declared.len() {
        return Err(WalletError::General(
            "re-plan has a different split count".to_string(),
        ));
    }
    let mut order: Vec<usize> = (0..declared.len()).collect();
    order.sort_by_key(|&i| declared[i]);
    fresh.sort_by_key(|split| split.utxos.len());
    let mut rank = vec![0; declared.len()];
    for (r, &i) in order.iter().enumerate() {
        rank[i] = r;
    }
    let mut fitted: Vec<SplitPlan> = rank.iter().map(|&r| fresh[r].clone()).collect();

    let used: HashSet<OutPoint> = fitted
        .iter()
        .flat_map(|split| split.utxos.iter().copied())
        .collect();
    let swept: HashSet<OutPoint> = pools[1].iter().map(|(outpoint, _)| *outpoint).collect();
    // Adding an input raises the rounded fee by at most the ceiling of its own
    // vbytes, so a coin worth that much never shrinks its split.
    let input_fee = fee_at_rate_sats(funding_tx_vsize(2) - funding_tx_vsize(1), fee_rate)
        .ok_or_else(|| WalletError::General("input fee arithmetic overflow".to_string()))?;
    let mut spare = pools.map(|mut pool| {
        pool.retain(|(outpoint, amount)| !used.contains(outpoint) && amount.to_sat() >= input_fee);
        pool.sort_by_key(|(_, amount)| *amount);
        pool.into_iter()
            .map(|(outpoint, _)| outpoint)
            .collect::<Vec<_>>()
    });
    for (split, &inputs) in fitted.iter_mut().zip(declared) {
        let short = inputs.saturating_sub(split.utxos.len());
        let pool = &mut spare[usize::from(split.utxos.first().is_some_and(|o| swept.contains(o)))];
        if pool.len() < short {
            return Err(WalletError::General(
                "too few spare coins to keep a split's declared input count".to_string(),
            ));
        }
        split.utxos.extend(pool.drain(..short));
    }
    // The taker pays for the declared counts only, so a split that came back
    // with more inputs spends the difference out of this hop's fee.
    check_over_budget_spend(
        &fitted,
        Some(declared),
        max_input_budget,
        fee_rate,
        swap_fee_sats,
    )?;
    net_policy_fees(&mut fitted, declared, max_input_budget, fee_rate, protocol)?;
    Ok(fitted)
}

/// Plans from the regular pool first, then the swept-swap pool; an empty plan
/// or a guard rejection falls through to the next pool. The sum against the
/// 1-input fee only orders the pools, so planning decides, not the sum.
#[allow(clippy::too_many_arguments)]
fn plan_from_pools(
    regular_pool: &[(OutPoint, Amount)],
    swap_pool: &[(OutPoint, Amount)],
    required: u64,
    total: Amount,
    max_splits: u32,
    max_input_budget: u32,
    fee_rate: f64,
    swap_fee_sats: Option<u64>,
    min_split: u64,
    exact_change: Option<u64>,
) -> Result<Vec<SplitPlan>, WalletError> {
    let sum =
        |pool: &[(OutPoint, Amount)]| pool.iter().map(|(_, amount)| amount.to_sat()).sum::<u64>();
    let mut guard_error = None;
    for pool in [regular_pool, swap_pool] {
        if sum(pool) >= required {
            let plan = plan_funding_splits(
                pool,
                total,
                max_splits,
                max_input_budget,
                fee_rate,
                min_split,
                exact_change,
            );
            if plan.is_empty() {
                continue;
            }
            if let Some(swap_fee_sats) = swap_fee_sats {
                if let Err(e) =
                    check_over_budget_spend(&plan, None, max_input_budget, fee_rate, swap_fee_sats)
                {
                    guard_error = guard_error.or(Some(e));
                    continue;
                }
            }
            return Ok(plan);
        }
    }
    // A pool whose plan only failed the guard explains the refusal better
    // than a bare balance shortfall.
    if let Some(e) = guard_error {
        return Err(e);
    }
    Err(WalletError::InsufficientFund {
        available: sum(regular_pool) + sum(swap_pool),
        required,
    })
}

impl Wallet {
    /// The regular and swept-swap pools planning may draw on: wallet coins
    /// neither locked nor held by an in-flight swap.
    pub(crate) fn plannable_pools(&self) -> [Vec<(OutPoint, Amount)>; 2] {
        let locked: HashSet<OutPoint> = self.list_lock_unspent().into_iter().collect();
        let to_pool = |listing: Vec<(ListUnspentResultEntry, _)>| -> Vec<(OutPoint, Amount)> {
            listing
                .into_iter()
                .map(|(entry, _)| (OutPoint::new(entry.txid, entry.vout), entry.amount))
                .filter(|(outpoint, _)| {
                    !locked.contains(outpoint) && !self.is_swap_reserved(outpoint)
                })
                .collect()
        };
        [
            to_pool(self.list_descriptor_utxo_spend_info()),
            to_pool(self.list_swept_incoming_swap_utxos()),
        ]
    }

    /// What funding can draw on now: the larger pool, since a plan never
    /// mixes the two.
    pub(crate) fn plannable_balance(&self) -> Amount {
        self.plannable_pools()
            .iter()
            .map(|pool| pool.iter().map(|(_, amount)| *amount).sum())
            .max()
            .unwrap_or(Amount::ZERO)
    }

    /// Funds `total` from the regular pool, or the swept-swap pool when the
    /// regular one cannot cover it; the two never mix. Manual selection caps
    /// the pool, so the split count degrades when the coins cannot support it.
    ///
    /// `swap_fee_sats` is `Some` only when a maker forwards a hop: it arms the
    /// over-budget guard. The taker's own hop passes `None`.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_funding(
        &self,
        total: Amount,
        max_splits: u32,
        fee_rate: f64,
        max_input_budget: u32,
        swap_fee_sats: Option<u64>,
        manually_selected_outpoints: Option<Vec<OutPoint>>,
        excluded_outpoints: Option<Vec<OutPoint>>,
        protocol: ProtocolVersion,
    ) -> Result<Vec<SplitPlan>, WalletError> {
        self.plan_funding_with_change(
            total,
            max_splits,
            fee_rate,
            max_input_budget,
            swap_fee_sats,
            manually_selected_outpoints,
            excluded_outpoints,
            protocol,
            None,
        )
    }

    /// [`Self::plan_funding`] for an exact spend when `exact_change` is set:
    /// each split's fee comes from its value, so its UTXOs need cover only the
    /// value plus that margin, which leaves room for non-dust change.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_funding_with_change(
        &self,
        total: Amount,
        max_splits: u32,
        fee_rate: f64,
        max_input_budget: u32,
        swap_fee_sats: Option<u64>,
        manually_selected_outpoints: Option<Vec<OutPoint>>,
        excluded_outpoints: Option<Vec<OutPoint>>,
        protocol: ProtocolVersion,
        exact_change: Option<u64>,
    ) -> Result<Vec<SplitPlan>, WalletError> {
        if self.sweep_needs_sync {
            return Err(WalletError::General(
                "Refresh the wallet before planning swap funding".into(),
            ));
        }
        let min_split = min_contract_value_sats(protocol, fee_rate)
            .ok_or_else(|| WalletError::General("contract floor cannot be priced".to_string()))?;
        if total.to_sat() < min_split {
            return Err(WalletError::General(format!(
                "Amount {} sats is below the {min_split} sat contract floor",
                total.to_sat()
            )));
        }
        let excluded: HashSet<OutPoint> =
            excluded_outpoints.unwrap_or_default().into_iter().collect();
        // Coin selection never mixes pools: the regular pool funds the plan
        // unless it cannot cover the spend, then the swept-swap pool does.
        let [mut regular_pool, mut swap_pool] = self.plannable_pools();
        regular_pool.retain(|(outpoint, _)| !excluded.contains(outpoint));
        swap_pool.retain(|(outpoint, _)| !excluded.contains(outpoint));

        let margin = match exact_change {
            Some(change) => change,
            None => funding_fee(1, fee_rate)?,
        };
        let required = total
            .to_sat()
            .checked_add(margin)
            .ok_or_else(|| WalletError::General("funding threshold overflow".to_string()))?;

        let manual = manually_selected_outpoints
            .filter(|outpoints| !outpoints.is_empty())
            .unwrap_or_default();
        let plan = if manual.is_empty() {
            plan_from_pools(
                &regular_pool,
                &swap_pool,
                required,
                total,
                max_splits,
                max_input_budget,
                fee_rate,
                swap_fee_sats,
                min_split,
                exact_change,
            )?
        } else {
            let manual_set: HashSet<OutPoint> = manual.iter().copied().collect();
            let in_manual = |pool: &[(OutPoint, Amount)]| {
                pool.iter()
                    .filter(|(op, _)| manual_set.contains(op))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let in_regular = in_manual(&regular_pool);
            let in_swap = in_manual(&swap_pool);
            if in_regular.len() + in_swap.len() != manual_set.len() {
                return Err(WalletError::General(
                    "Some manually selected UTXOs are unavailable, locked, or excluded".to_string(),
                ));
            }
            if !in_regular.is_empty() && !in_swap.is_empty() {
                return Err(WalletError::General(
                    "Cannot mix regular and swap UTXOs in manual selection".to_string(),
                ));
            }
            let pool = if in_regular.is_empty() {
                in_swap
            } else {
                in_regular
            };
            let plan = plan_funding_splits(
                &pool,
                total,
                max_splits,
                max_input_budget,
                fee_rate,
                min_split,
                exact_change,
            );
            if plan.is_empty() {
                return Err(WalletError::InsufficientFund {
                    available: pool.iter().map(|(_, amount)| amount.to_sat()).sum(),
                    required,
                });
            }
            // Inputs past the taker's budget cost real fees the taker never
            // reimburses; manual selection has no fallback pool, so the guard
            // fails the swap here. The 68 vB model upper-bounds that cost.
            if let Some(swap_fee_sats) = swap_fee_sats {
                check_over_budget_spend(&plan, None, max_input_budget, fee_rate, swap_fee_sats)?;
            }
            plan
        };

        Ok(plan)
    }

    /// Spends exactly a frozen plan: one transaction per split, paired with
    /// the destinations in order. A planned outpoint that has since gone
    /// fails the swap — the plan is never re-derived here.
    pub fn execute_funding_plan(
        &mut self,
        plan: &[SplitPlan],
        destinations: &[Address],
        fee_rate: f64,
    ) -> Result<CreateFundingTxesResult, WalletError> {
        self.execute_funding_plan_logged(plan, None, destinations, fee_rate)
    }

    /// [`Self::execute_funding_plan`], but split `i` spends exactly
    /// `spends[i]` of its inputs: its value goes to the destination, the
    /// rest of `spends[i]` to the miner, and everything else back as change.
    pub fn execute_exact_funding_plan(
        &mut self,
        plan: &[SplitPlan],
        spends: &[Amount],
        destinations: &[Address],
        fee_rate: f64,
    ) -> Result<CreateFundingTxesResult, WalletError> {
        self.execute_funding_plan_logged(plan, Some(spends), destinations, fee_rate)
    }

    fn execute_funding_plan_logged(
        &mut self,
        plan: &[SplitPlan],
        spends: Option<&[Amount]>,
        destinations: &[Address],
        fee_rate: f64,
    ) -> Result<CreateFundingTxesResult, WalletError> {
        self.sync_before_spend()?;
        let result = self.execute_funding_plan_inner(plan, spends, destinations, fee_rate);

        if let Err(e) = &result {
            log::error!("Failed to execute funding plan: {e:?}");
        }

        #[cfg(debug_assertions)]
        if let Ok(funding) = &result {
            log::debug!(
                "[FUNDING_STATE] Source: wallet::funding::execute_funding_plan | Wallet: {} | FundingTxs: {} | MinerFee: {}",
                self.get_name(),
                funding.funding_txes.len(),
                funding.total_miner_fee,
            );
        }

        result
    }

    fn execute_funding_plan_inner(
        &mut self,
        plan: &[SplitPlan],
        spends: Option<&[Amount]>,
        destinations: &[Address],
        fee_rate: f64,
    ) -> Result<CreateFundingTxesResult, WalletError> {
        if plan.is_empty() {
            return Err(WalletError::General(
                "cannot execute an empty funding plan".to_string(),
            ));
        }
        if spends.is_some_and(|spends| spends.len() != plan.len()) {
            return Err(WalletError::General(
                "an exact funding plan needs one spend per split".to_string(),
            ));
        }
        if destinations.len() < plan.len() {
            return Err(WalletError::General(format!(
                "funding plan has {} splits but only {} destinations",
                plan.len(),
                destinations.len()
            )));
        }
        let locked: HashSet<OutPoint> = self.list_lock_unspent().into_iter().collect();
        let mut available = self.list_descriptor_utxo_spend_info();
        available.extend(self.list_swept_incoming_swap_utxos());

        let mut funding_txes = Vec::<Transaction>::new();
        let mut payment_output_positions = Vec::<u32>::new();
        let mut total_miner_fee = 0;

        for (i, (split, address)) in plan.iter().zip(destinations.iter()).enumerate() {
            let coins_to_spend: Vec<_> = split
                .utxos
                .iter()
                .map(|outpoint| {
                    if locked.contains(outpoint) {
                        return Err(WalletError::General(format!(
                            "planned funding input {outpoint} is locked"
                        )));
                    }
                    available
                        .iter()
                        .find(|(entry, _)| OutPoint::new(entry.txid, entry.vout) == *outpoint)
                        .cloned()
                        .ok_or_else(|| {
                            WalletError::General(format!(
                                "planned funding input {outpoint} is no longer in the wallet"
                            ))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;

            // Create destination with output - currently, destination is an array with a single address, i.e only a single transaction.
            let target = match spends {
                Some(spends) => SpendTarget::ExactSpend {
                    outputs: vec![(address.clone(), split.value)],
                    spend: spends[i],
                    change_address_type: AddressType::P2TR,
                },
                None => SpendTarget::Multi {
                    outputs: vec![(address.clone(), split.value)],
                    op_return_data: None,
                    change: Change::New(AddressType::P2TR),
                },
            };

            // Creates and Signs Transactions via the spend_coins API
            let funding_tx = self.spend_coins_to(&coins_to_spend, target, fee_rate)?;

            // Record this transaction in our results.
            let payment_pos = 0; // assuming the payment output position is 0

            // The exact fee is inputs minus outputs; the wallet built the
            // tx, so no vsize estimate is needed.
            let input_sum: u64 = coins_to_spend
                .iter()
                .map(|(entry, _)| entry.amount.to_sat())
                .sum();
            let output_sum: u64 = funding_tx.output.iter().map(|o| o.value.to_sat()).sum();
            total_miner_fee += input_sum.checked_sub(output_sum).ok_or_else(|| {
                WalletError::General("funding tx outputs exceed its inputs".to_string())
            })?;

            funding_txes.push(funding_tx);
            payment_output_positions.push(payment_pos);
        }

        Ok(CreateFundingTxesResult {
            funding_txes,
            payment_output_positions,
            total_miner_fee,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{hashes::Hash, Txid};

    /// Planner mechanics do not depend on the floor's value; this one binds
    /// in the fewer-splits case and nowhere else.
    const FLOOR: u64 = 5_000;

    fn utxo(index: u32, sats: u64) -> (OutPoint, Amount) {
        (
            OutPoint::new(Txid::from_byte_array([index as u8; 32]), index),
            Amount::from_sat(sats),
        )
    }

    fn pool(entries: &[(u32, u64)]) -> Vec<(OutPoint, Amount)> {
        entries.iter().map(|(i, s)| utxo(*i, *s)).collect()
    }

    /// Six coins of one value, indexed from `start`.
    fn even_pool(start: u32, sats: u64) -> Vec<(OutPoint, Amount)> {
        pool(&(start..start + 6).map(|i| (i, sats)).collect::<Vec<_>>())
    }

    #[test]
    fn min_change_skips_a_coin_that_leaves_dust() {
        // At 1 sat/vB one input costs 165: 50_200 covers the fee but leaves
        // 200 sats of change, below the 330 margin, so the larger coin funds.
        let pool = pool(&[(1, 50_200), (2, 60_000)]);
        let plan = plan_funding_splits(&pool, Amount::from_sat(50_000), 1, 3, 1.0, FLOOR, None);
        assert_eq!(plan[0].utxos, vec![pool[0].0]);
        let plan =
            plan_funding_splits(&pool, Amount::from_sat(50_000), 1, 3, 1.0, FLOOR, Some(330));
        assert_eq!(plan[0].utxos, vec![pool[1].0]);
        assert_eq!(plan[0].value.to_sat(), 50_000);
    }

    #[test]
    fn exact_change_needs_no_fee_margin() {
        // At 5 sat/vB one input costs 825, more than the 400 sats this coin
        // leaves. An exact spend pays that fee from the value, so it fits.
        let pool = pool(&[(1, 50_400)]);
        let plan = plan_funding_splits(&pool, Amount::from_sat(50_000), 1, 3, 5.0, FLOOR, None);
        assert!(plan.is_empty());
        let plan =
            plan_funding_splits(&pool, Amount::from_sat(50_000), 1, 3, 5.0, FLOOR, Some(330));
        assert_eq!(plan[0].utxos, vec![pool[0].0]);
    }

    #[test]
    fn full_split_count_when_pool_allows() {
        let plan = plan_funding_splits(
            &pool(&[(1, 100_000), (2, 100_000), (3, 100_000)]),
            Amount::from_sat(120_000),
            3,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 3);
        assert!(plan.iter().all(|split| split.utxos.len() == 1));
        assert!(plan.iter().all(|split| split.value.to_sat() == 40_000));
    }

    #[test]
    fn degrades_to_one_split_when_splits_starve_each_other() {
        let plan = plan_funding_splits(
            &pool(&[(1, 60_000), (2, 50_000), (3, 40_000)]),
            Amount::from_sat(120_000),
            3,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos.len(), 3);
        assert_eq!(plan[0].value.to_sat(), 120_000);
    }

    #[test]
    fn smallest_covering_combo_keeps_later_splits_feasible() {
        // 15k + 5k covers a 15k split (need 15_233) twice; largest-first
        // would burn both 15k coins on split one and degrade to a single
        // split.
        let plan = plan_funding_splits(
            &pool(&[(1, 15_000), (2, 15_000), (3, 5_000), (4, 5_000)]),
            Amount::from_sat(30_000),
            2,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 2);
        for split in &plan {
            assert_eq!(split.value.to_sat(), 15_000);
            let mut vouts: Vec<u32> = split.utxos.iter().map(|op| op.vout).collect();
            vouts.sort_unstable();
            assert_eq!(vouts.len(), 2);
            assert!(vouts[0] <= 2 && vouts[1] >= 3);
        }
    }

    #[test]
    fn greedy_fill_packs_three_inputs_within_budget() {
        // No single (need 20_165) or pair (need 20_233) covers the split;
        // the fill takes 10k, then 9k, then the smallest coin above the
        // 1_301 sat deficit — 9k.
        let plan = plan_funding_splits(
            &pool(&[(1, 10_000), (2, 9_000), (3, 9_000), (4, 9_000)]),
            Amount::from_sat(20_000),
            1,
            3,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos.len(), 3);
        assert_eq!(plan[0].value.to_sat(), 20_000);
    }

    #[test]
    fn infeasible_input_counts_are_skipped_without_changing_the_plan() {
        // need(1) = 6_065 and need(2) = 6_133 exceed the top-1 (3_000) and
        // top-2 (6_000) sums, so the search prunes n = 1 and n = 2 — exactly
        // the counts smallest_cover already proves infeasible — and n = 3
        // covers need(3) = 6_201.
        let pool = pool(&[(1, 3_000), (2, 3_000), (3, 3_000)]);
        assert!(smallest_cover(&pool, 1, 6_065, true).is_none());
        assert!(smallest_cover(&pool, 2, 6_133, true).is_none());
        let plan = plan_funding_splits(&pool, Amount::from_sat(5_900), 1, 3, 1.0, FLOOR, None);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos.len(), 3);
        assert_eq!(plan[0].value.to_sat(), 5_900);
    }

    #[test]
    fn greedy_fill_closes_the_gap_on_the_last_slot() {
        // 60k, then 30k (within the 40k deficit), leaves 10k. The largest
        // coin within it, 5k, would end three inputs at 95k; the last slot
        // takes 20k, the smallest coin above the deficit.
        let pool = pool(&[
            (1, 60_000),
            (2, 30_000),
            (3, 25_000),
            (4, 20_000),
            (5, 5_000),
        ]);
        assert_eq!(smallest_cover(&pool, 3, 100_000, true), Some(vec![0, 1, 3]));
    }

    #[test]
    fn three_inputs_fund_a_split_whenever_the_top_three_cover() {
        // need(3) = 99_301 sits under the top-3 sum (115k), so n = 3 must
        // plan; a fill that ran short there would fall to n = 4.
        let plan = plan_funding_splits(
            &pool(&[
                (1, 60_000),
                (2, 30_000),
                (3, 25_000),
                (4, 20_000),
                (5, 5_000),
            ]),
            Amount::from_sat(99_000),
            1,
            u32::MAX,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        let mut vouts: Vec<u32> = plan[0].utxos.iter().map(|op| op.vout).collect();
        vouts.sort_unstable();
        assert_eq!(vouts, vec![1, 2, 4]);
        assert_eq!(plan[0].value.to_sat(), 99_000);
    }

    #[test]
    fn last_slot_cover_does_not_cost_a_split() {
        // The last-slot cover funds the first 99k split with 60k+30k+20k and
        // leaves 96k for the second. The plain fill takes 60k+30k+6k+6k, so
        // the 28k coins and 20k still fund the second: two splits, not one.
        let plan = plan_funding_splits(
            &pool(&[
                (1, 60_000),
                (2, 30_000),
                (3, 28_000),
                (4, 28_000),
                (5, 28_000),
                (6, 20_000),
                (7, 6_000),
                (8, 6_000),
            ]),
            Amount::from_sat(198_000),
            2,
            4,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 2);
        let mut vouts: Vec<Vec<u32>> = plan
            .iter()
            .map(|split| {
                let mut v: Vec<u32> = split.utxos.iter().map(|op| op.vout).collect();
                v.sort_unstable();
                v
            })
            .collect();
        vouts.sort_unstable();
        assert_eq!(vouts, vec![vec![1, 2, 7, 8], vec![3, 4, 5, 6]]);
        assert!(plan.iter().all(|split| split.value.to_sat() == 99_000));
    }

    #[test]
    fn stays_within_input_budget_when_possible() {
        // 6 dust UTXOs: every k > 1 needs 3+ inputs per split, over budget 2,
        // so the planner falls back to a single over-budget split.
        let plan = plan_funding_splits(
            &even_pool(1, 10_000),
            Amount::from_sat(50_000),
            2,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos.len(), 6);
    }

    #[test]
    fn contract_floor_covers_costliest_spend_and_dust() {
        // P2TR dust 330 + taproot script path 155 vB, legacy contract tx 150 + spend 150 vB.
        let floor = |protocol, rate| min_contract_value_sats(protocol, rate).unwrap();
        assert_eq!(floor(ProtocolVersion::Taproot, 1.0), 485);
        assert_eq!(floor(ProtocolVersion::Legacy, 1.0), 630);
        assert_eq!(floor(ProtocolVersion::Taproot, 10.0), 1_880);
        assert_eq!(floor(ProtocolVersion::Legacy, 10.0), 3_330);
    }

    #[test]
    fn split_floor_forces_fewer_splits() {
        // 2 splits of 9000 sats would sit below the 5000 sat floor each.
        let plan = plan_funding_splits(
            &pool(&[(1, 20_000)]),
            Amount::from_sat(9_000),
            2,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].value.to_sat(), 9_000);
    }

    #[test]
    fn empty_when_pool_cannot_cover_total_and_fee() {
        let plan = plan_funding_splits(
            &pool(&[(1, 10_000)]),
            Amount::from_sat(50_000),
            3,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert!(plan.is_empty());
    }

    #[test]
    fn falls_through_to_swap_pool_when_regular_plan_misses() {
        // 6 x 8_800 clears the 1-input heuristic (52_800 >= 51_650) but the
        // 1-split plan needs 55_050; the swap pool's 60_000 coin covers it.
        let regular = even_pool(1, 8_800);
        let swap = pool(&[(7, 60_000)]);
        let required = 50_000 + fee_at_rate_sats(funding_tx_vsize(1), 10.0).unwrap();
        let plan = plan_from_pools(
            &regular,
            &swap,
            required,
            Amount::from_sat(50_000),
            2,
            2,
            10.0,
            None,
            FLOOR,
            None,
        )
        .unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos, vec![swap[0].0]);
        assert_eq!(plan[0].value.to_sat(), 50_000);
    }

    #[test]
    fn regular_pool_plans_first_when_it_covers() {
        let regular = pool(&[(1, 60_000)]);
        let swap = pool(&[(2, 60_000)]);
        let required = 50_000 + fee_at_rate_sats(funding_tx_vsize(1), 10.0).unwrap();
        let plan = plan_from_pools(
            &regular,
            &swap,
            required,
            Amount::from_sat(50_000),
            1,
            2,
            10.0,
            None,
            FLOOR,
            None,
        )
        .unwrap();
        assert_eq!(plan[0].utxos, vec![regular[0].0]);
    }

    #[test]
    fn insufficient_when_neither_pool_covers_the_plan() {
        // The regular pool misses the real plan and the swap pool fails the
        // heuristic; the error reports both pools' combined availability.
        let regular = even_pool(1, 8_800);
        let swap = pool(&[(7, 40_000)]);
        let required = 50_000 + fee_at_rate_sats(funding_tx_vsize(1), 10.0).unwrap();
        let result = plan_from_pools(
            &regular,
            &swap,
            required,
            Amount::from_sat(50_000),
            2,
            2,
            10.0,
            None,
            FLOOR,
            None,
        );
        assert!(matches!(
            result,
            Err(WalletError::InsufficientFund {
                available: 92_800,
                required: 51_650,
            })
        ));
    }

    #[test]
    fn guard_rejection_falls_through_to_the_swap_pool() {
        // Regular pool: only plan is one 6-input split costing 5 x 68 x 10 =
        // 3_400 sats over budget against a 501 sat hop. The swap pool's
        // single coin plans 1-input with zero over-budget spend.
        let regular = even_pool(1, 10_000);
        let swap = pool(&[(7, 60_000)]);
        let required = 50_000 + fee_at_rate_sats(funding_tx_vsize(1), 10.0).unwrap();
        let plan = plan_from_pools(
            &regular,
            &swap,
            required,
            Amount::from_sat(50_000),
            2,
            1,
            10.0,
            Some(501),
            FLOOR,
            None,
        )
        .unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos, vec![swap[0].0]);
        assert_eq!(plan[0].value.to_sat(), 50_000);
    }

    #[test]
    fn guard_rejection_in_both_pools_keeps_the_loss_error() {
        // Both pools fragment into one 6-input split over the 501 sat hop;
        // the error must still say the swap costs more than it earns.
        let regular = even_pool(1, 10_000);
        let swap = even_pool(7, 10_000);
        let required = 50_000 + fee_at_rate_sats(funding_tx_vsize(1), 10.0).unwrap();
        let result = plan_from_pools(
            &regular,
            &swap,
            required,
            Amount::from_sat(50_000),
            2,
            1,
            10.0,
            Some(501),
            FLOOR,
            None,
        );
        assert!(matches!(
            result,
            Err(WalletError::General(message)) if message.contains("exceeding the 501 sats")
        ));
    }

    #[test]
    fn planner_is_deterministic() {
        let pool = pool(&[(1, 60_000), (2, 50_000), (3, 40_000), (4, 90_000)]);
        let first = plan_funding_splits(&pool, Amount::from_sat(100_000), 3, 2, 1.0, FLOOR, None);
        let second = plan_funding_splits(&pool, Amount::from_sat(100_000), 3, 2, 1.0, FLOOR, None);
        assert_eq!(first, second);
    }

    #[test]
    fn manual_selection_caps_the_pool() {
        // plan_funding passes only the selected coins as the pool; a request
        // they cannot cover comes back empty instead of funding later splits
        // from the rest of the wallet.
        let plan = plan_funding_splits(
            &pool(&[(1, 30_000), (2, 30_000)]),
            Amount::from_sat(120_000),
            2,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert!(plan.is_empty());
    }

    #[test]
    fn manual_selection_degrades_the_split_count() {
        // One selected coin, two requested splits: split 1 has nothing left
        // to draw, so the plan degrades to a single split.
        let plan = plan_funding_splits(
            &pool(&[(1, 55_000)]),
            Amount::from_sat(50_000),
            2,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos.len(), 1);
        assert_eq!(plan[0].value.to_sat(), 50_000);
    }

    #[test]
    fn policy_fee_netting_prices_each_split_by_its_inputs() {
        // The planner nets nothing; the maker then deducts each split's
        // policy fee — 165 sats for a 1-input tx at 1 sat/vB.
        let mut plan = plan_funding_splits(
            &pool(&[(1, 100_000), (2, 100_000), (3, 100_000)]),
            Amount::from_sat(120_000),
            3,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert!(plan.iter().all(|split| split.value.to_sat() == 40_000));
        let priced: Vec<usize> = plan.iter().map(|split| split.utxos.len()).collect();
        net_policy_fees(&mut plan, &priced, 2, 1.0, ProtocolVersion::Taproot).unwrap();
        assert!(plan.iter().all(|split| split.value.to_sat() == 39_835));
        let forwarded: u64 = plan.iter().map(|split| split.value.to_sat()).sum();
        assert_eq!(forwarded, 120_000 - 3 * 165);
    }

    #[test]
    fn policy_fee_netting_ignores_inputs_above_budget_in_price() {
        // Dust pool forces one 6-input split at budget 2: the value loses
        // only the 2-input policy price; the maker eats the rest.
        let mut plan = plan_funding_splits(
            &even_pool(1, 10_000),
            Amount::from_sat(50_000),
            2,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        let priced: Vec<usize> = plan.iter().map(|split| split.utxos.len()).collect();
        net_policy_fees(&mut plan, &priced, 2, 1.0, ProtocolVersion::Taproot).unwrap();
        assert_eq!(plan[0].value.to_sat(), 50_000 - 233);
    }

    #[test]
    fn policy_fee_netting_rejects_a_split_pushed_below_the_floor() {
        // At 100 sat/vB the policy price of the 1-input split (16_500 sats)
        // exceeds its 5_000 sat value; netting must fail, not go negative.
        let mut plan = plan_funding_splits(
            &pool(&[(1, 20_000)]),
            Amount::from_sat(5_000),
            1,
            2,
            1.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        let priced: Vec<usize> = plan.iter().map(|split| split.utxos.len()).collect();
        assert!(net_policy_fees(&mut plan, &priced, 2, 100.0, ProtocolVersion::Taproot).is_err());
    }

    fn split(indices: &[u32], sats: u64) -> SplitPlan {
        SplitPlan {
            utxos: indices.iter().map(|&i| utxo(i, 0).0).collect(),
            value: Amount::from_sat(sats),
        }
    }

    /// The regular pool holds `regular`, the swept-swap pool `swept`.
    fn pools(regular: &[(u32, u64)], swept: &[(u32, u64)]) -> [Vec<(OutPoint, Amount)>; 2] {
        [pool(regular), pool(swept)]
    }

    #[test]
    fn a_replan_pairs_each_split_with_a_declared_count_it_covers() {
        // Declared [2, 1]; the re-plan comes back as [1 input, 2 inputs]. The
        // 2-input split takes slot 0 and both are netted at the declared
        // prices: 233 sats for two inputs, 165 for one, at 1 sat/vB.
        let fresh = vec![split(&[1], 40_000), split(&[2, 3], 60_000)];
        let coins = pools(&[(1, 50_000), (2, 30_000), (3, 40_000)], &[]);
        let fitted = fit_declared_shape(
            fresh,
            &[2, 1],
            coins,
            2,
            1.0,
            u64::MAX,
            ProtocolVersion::Taproot,
        )
        .unwrap();
        assert_eq!(fitted[0].utxos.len(), 2);
        assert_eq!(fitted[0].value.to_sat(), 60_000 - 233);
        assert_eq!(fitted[1].utxos.len(), 1);
        assert_eq!(fitted[1].value.to_sat(), 40_000 - 165);
    }

    #[test]
    fn a_short_replanned_split_takes_the_smallest_spare_coin_of_its_pool() {
        // Declared [2]; one large coin now covers the split alone. The taker
        // pays for two inputs, so the smallest spare regular coin joins it.
        let fresh = vec![split(&[1], 150_000)];
        let coins = pools(&[(1, 300_000), (2, 20_000), (3, 10_000)], &[(4, 1_000)]);
        let fitted = fit_declared_shape(
            fresh,
            &[2],
            coins,
            2,
            1.0,
            u64::MAX,
            ProtocolVersion::Taproot,
        )
        .unwrap();
        assert_eq!(fitted[0].utxos, vec![utxo(1, 0).0, utxo(3, 0).0]);
        assert_eq!(fitted[0].value.to_sat(), 150_000 - 233);
    }

    #[test]
    fn padding_skips_a_spare_coin_worth_less_than_its_input_fee() {
        // At 1 sat/vB an input costs 68 sats; a 50-sat coin would shrink the
        // split's funds, so the next smallest spare is taken instead.
        let fresh = vec![split(&[1], 150_000)];
        let coins = pools(&[(1, 300_000), (2, 50), (3, 10_000)], &[]);
        let fitted = fit_declared_shape(
            fresh,
            &[2],
            coins,
            2,
            1.0,
            u64::MAX,
            ProtocolVersion::Taproot,
        )
        .unwrap();
        assert_eq!(fitted[0].utxos, vec![utxo(1, 0).0, utxo(3, 0).0]);
    }

    #[test]
    fn a_replan_without_spare_coins_in_the_split_pool_is_refused() {
        // The only spare coin sits in the swept-swap pool; pools never mix.
        let fresh = vec![split(&[1], 150_000)];
        let coins = pools(&[(1, 300_000)], &[(4, 1_000)]);
        assert!(fit_declared_shape(
            fresh,
            &[2],
            coins,
            2,
            1.0,
            u64::MAX,
            ProtocolVersion::Taproot
        )
        .is_err());
        let short = vec![split(&[1, 2], 100_000)];
        let coins = pools(&[(1, 60_000), (2, 60_000)], &[]);
        assert!(
            fit_declared_shape(
                short,
                &[1, 1],
                coins,
                2,
                1.0,
                u64::MAX,
                ProtocolVersion::Taproot
            )
            .is_err(),
            "a different split count is refused"
        );
    }

    #[test]
    fn a_replan_spending_past_its_declared_counts_must_fit_the_swap_fee() {
        // Declared [1]; the re-plan needs three inputs. The taker pays for
        // one, so the maker covers 2 x 68 = 136 sats out of its fee.
        let fresh = || vec![split(&[1, 2, 3], 100_000)];
        let coins = || pools(&[(1, 40_000), (2, 40_000), (3, 40_000)], &[]);
        let declared = &[1];
        assert!(fit_declared_shape(
            fresh(),
            declared,
            coins(),
            2,
            1.0,
            135,
            ProtocolVersion::Taproot
        )
        .is_err());
        assert!(fit_declared_shape(
            fresh(),
            declared,
            coins(),
            2,
            1.0,
            136,
            ProtocolVersion::Taproot
        )
        .is_ok());
    }

    #[test]
    fn over_budget_guard_weighs_the_spend_against_the_swap_fee() {
        // Dust pool at 10 sat/vB, budget 1: the only feasible plan is one
        // 6-input split, so the maker pays 5 x 68 vB = 3400 sats itself.
        let plan = plan_funding_splits(
            &even_pool(1, 10_000),
            Amount::from_sat(50_000),
            2,
            1,
            10.0,
            FLOOR,
            None,
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].utxos.len(), 6);
        let over_budget = fee_at_rate_sats(funding_tx_vsize(6), 10.0).unwrap()
            - fee_at_rate_sats(funding_tx_vsize(1), 10.0).unwrap();
        assert_eq!(over_budget, 5 * 68 * 10);
        let result = check_over_budget_spend(&plan, None, 1, 10.0, 1_000);
        assert!(matches!(result, Err(WalletError::General(_))));
        // A swap fee comfortably above that 3400 sat spend passes instead.
        assert!(check_over_budget_spend(&plan, None, 1, 10.0, 10_000).is_ok());
    }
}

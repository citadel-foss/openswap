//! Admission: what the maker refuses, or plans differently, before it reserves
//! anything. Out-of-bounds, forged or over-cap `SwapDetails`, liquidity it does
//! not have, parameters the taker refuses at prepare time, and split counts it
//! must degrade.

use bitcoin::{
    secp256k1::{rand::rngs::OsRng, Secp256k1, SecretKey},
    Address, Amount, Network,
};
use bitcoind::bitcoincore_rpc::RpcApi;
use openswap::{
    maker::MakerServer,
    protocol::common_messages::ProtocolVersion,
    taker::{
        api::MAX_ONCHAIN_REQUIRED_CONFIRMS, error::TakerError, MakerState, SwapParams,
        TakerBehavior, UnavailableReason, UnavailableState,
    },
    utill::{MAX_TX_COUNT, MIN_RELAY_FEE_RATE},
    wallet::{min_contract_value_sats, AddressType, Destination},
};

use crate::test_framework::*;

use super::wait_for_log_after;

use log::info;
use std::{sync::Arc, time::Duration};

#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    setup = [
        // 4 UTXOs, not the usual 3: the above-maximum cases need the taker to hold
        // more than the maker is willing to swap.
        fund_taker_default(4),
        fund_makers_default(),
        start_makers(120),
        verify_maker_pre_swap_balances(),
        mine(1),
    ],
)]
fn maker_rejects_out_of_bounds_swap_details(world: &mut World) {
    let before = world.balances();

    // The maker advertises min = the smallest swap it accepts, and max = its
    // spendable liquidity. One sat under one relay-floor contract is below both.
    let maker_offer_max = world.makers()[0].balances().regular;
    let contract_floor =
        min_contract_value_sats(ProtocolVersion::Taproot, MIN_RELAY_FEE_RATE).unwrap();
    let below_min = Amount::from_sat(contract_floor - 1);
    let above_max = maker_offer_max + Amount::from_sat(100_000);
    info!(
        "Maker offer max: {}, testing below_min={} and above_max={}",
        maker_offer_max, below_min, above_max
    );

    let preferred: Vec<String> = world.makers().iter().map(|m| m.address()).collect();

    // ---- 1. Below minimum, taker-side offerbook filter ----
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, below_min, 2)
                .with_tx_count(1)
                .with_required_confirms(1),
        )
        .expect_err("an amount under the maker's min_size must not be routable");
    assert!(
        matches!(err, TakerError::NotEnoughMakersInOfferBook),
        "Expected NotEnoughMakersInOfferBook for below-minimum amount, got: {:?}",
        err
    );
    info!("Below-minimum request rejected by the offerbook filter");

    // ---- 2. Above maximum, taker-side offerbook filter ----
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, above_max, 2)
                .with_tx_count(1)
                .with_required_confirms(1),
        )
        .expect_err("an amount over the maker's max_size must not be routable");
    assert!(
        matches!(err, TakerError::NotEnoughMakersInOfferBook),
        "Expected NotEnoughMakersInOfferBook for above-maximum amount, got: {:?}",
        err
    );
    info!("Above-maximum request rejected by the offerbook filter");

    // ---- 2b. One sat over max: maker 0 is declared the send amount less our funding fee, so it is still in range ----
    // The filter must use that declared amount, so selection succeeds and
    // CloseEarly is what stops the swap.
    let smallest_max = world
        .makers()
        .iter()
        .map(|maker| maker.balances().regular)
        .min()
        .unwrap();
    world.taker_mut().set_behavior(TakerBehavior::CloseEarly);
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, smallest_max + Amount::ONE_SAT, 2)
                .with_tx_count(1)
                .with_required_confirms(1),
        )
        .expect_err("CloseEarly must abort prepare_swap");
    assert!(
        format!("{:?}", err).contains("Closing early after maker selection"),
        "the offerbook filter must use the declared amount, got: {:?}",
        err
    );
    world.taker_mut().set_behavior(TakerBehavior::Normal);

    // ---- 3. Below minimum, past the filter: our own planner refuses the contract ----
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, below_min, 2)
                .with_tx_count(1)
                .with_required_confirms(1)
                .with_preferred_makers(preferred.clone()),
        )
        .expect_err("the taker must refuse to fund a contract under the floor");
    let msg = format!("{:?}", err);
    assert!(
        msg.contains(&format!(
            "Amount {} sats is below the {} sat contract floor",
            below_min.to_sat(),
            contract_floor
        )),
        "Expected the contract floor refusal, got: {}",
        msg
    );
    info!("Taker refused below-minimum request: {}", msg);

    // ---- 4. Above maximum, past the filter, caught at negotiation ----
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, above_max, 2)
                .with_tx_count(1)
                .with_required_confirms(1)
                .with_preferred_makers(preferred.clone()),
        )
        .expect_err("negotiation must refuse an amount over the maker's maximum");
    // Maker 0 is declared the amount less the taker's own funding fee: one
    // split spends all four 0.05 BTC coins, 97 + 68 x 4 = 369 sats at 1 sat/vB.
    let msg = format!("{:?}", err);
    assert!(
        msg.contains(&format!(
            "Send amount ({} sats) exceeds maker 0 max_size",
            above_max.to_sat() - 369
        )),
        "Expected the negotiation max_size guard, got: {}",
        msg
    );
    info!("Negotiation refused above-maximum request: {}", msg);

    // ---- 5. Taker aborts after maker selection, before negotiating ----
    world.taker_mut().set_behavior(TakerBehavior::CloseEarly);
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500000), 2)
                .with_tx_count(1)
                .with_required_confirms(1),
        )
        .expect_err("CloseEarly must abort prepare_swap");
    info!("Taker closed early after maker selection: {:?}", err);
    world.taker_mut().set_behavior(TakerBehavior::Normal);

    // ---- 6. Forged below-minimum reaches the maker's own guard ----
    // The nominal 500_000 passes both taker-side layers; the hook rewrites
    // the amount only on the wire, so the maker guard is what must refuse.
    world
        .taker_mut()
        .set_behavior(TakerBehavior::ForgeBounds(below_min));
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 2)
                .with_tx_count(1)
                .with_required_confirms(1)
                .with_preferred_makers(preferred.clone()),
        )
        .expect_err("the maker's own guard must refuse a forged below-minimum amount");
    info!("Maker guard refused forged below-minimum: {:?}", err);

    // ---- 7. Forged above-maximum reaches the maker's own guard ----
    world
        .taker_mut()
        .set_behavior(TakerBehavior::ForgeBounds(above_max));
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 2)
                .with_tx_count(1)
                .with_required_confirms(1)
                .with_preferred_makers(preferred.clone()),
        )
        .expect_err("the maker's own guard must refuse a forged above-maximum amount");
    info!("Maker guard refused forged above-maximum: {:?}", err);

    // ---- 8. Resent SwapDetails: identical refreshes, mutated is rejected ----
    // The hook resends the admitted details unchanged, then with +1 sat. The
    // error string it surfaces tells which arm the maker took for each.
    world
        .taker_mut()
        .set_behavior(TakerBehavior::ResendMutatedDetails);
    let err = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 2)
                .with_tx_count(1)
                .with_required_confirms(1)
                .with_preferred_makers(preferred),
        )
        .expect_err("the resend hook must surface the maker's decision");
    let msg = format!("{:?}", err);
    assert!(
        msg.contains("Maker rejected mutated resent SwapDetails"),
        "Expected the mutated resend to be rejected after the identical one was accepted, got: {}",
        msg
    );
    world.taker_mut().set_behavior(TakerBehavior::Normal);

    world.shutdown_makers();

    assert_log!(world; {
        has "closing early after maker selection",
        // The forged amounts got past both taker-side layers, so the refusal must
        // come from the maker's own guard, logged as a handler error on drop.
        has "Swap amount below the incoming contract floor",
        has "Swap amount above maximum",
        // The mutated resend dies on the whole-agreement compare: one value, so
        // no single field — feerate included — can drift between connections.
        has "parameters differ from stored swap",
    });

    // Nothing was funded, so nothing may have moved. Taker: 4 UTXOs of 0.05
    // BTC, none of them spent. Makers: 4 UTXOs of 0.05 BTC minus the fidelity
    // bond and its fee.
    world.sync_all();
    assert_balances!(world, since before; {
        taker: {
            regular: 20_000_000,
            swap: 0,
            contract: 0,
            fidelity: 0,
            spendable: 20_000_000,
            loss: 0,
        },
        makers: {
            regular: 14_999_757,
            swap: 0,
            contract: 0,
            fidelity: BOND,
            spendable: 14_999_757,
            gain: 0,
        },
    });

    info!("Maker SwapDetails rejection test completed successfully!");
}

#[world_test(
    backend = BitcoindBackend,
    makers = 1,
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers_without_sync(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 1),
)]
fn low_swap_liquidity(world: &mut World, params: SwapParams) {
    // Drain the Maker wallet after fidelity bond is created
    drain_maker_liquidity_after_fidelity(world.makers()[0].inner(), world.bitcoind());
    // Mine a block to confirm the drain, then sync maker wallet
    world.mine(1);
    world.makers()[0].sync();
    // The offerbook may still hold the offer fetched before the drain: it is
    // not refetched while younger than OFFER_MAX_AGE_BEFORE_REFRESH (10s in
    // tests). Poll the maker so selection sees the drained max_size=0 offer.
    world
        .taker()
        .inner()
        .poll_maker(world.makers()[0].address())
        .expect("re-poll of the drained maker should answer");

    info!("Maker should be halted due to low swap liquidity");

    info!("Initiating openswap (Will fail due to maker not accepting any offer due to low swap liquidity)");

    // Attempt the swap - it will fail because maker has no liquidity
    let err = world
        .taker_mut()
        .prepare(params.clone())
        .expect_err("Swap should have failed due to insufficient maker liquidity");
    assert!(
        matches!(err, TakerError::NotEnoughMakersInOfferBook),
        "Expected NotEnoughMakersInOfferBook, got: {:?}",
        err
    );
    // The refusal must come from the drained maker: its max=0 offer cannot
    // price any amount, so the offerbook sidelines it.
    let drained = world.maker_standing(0);
    assert!(
        matches!(
            drained,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::UnpriceableOffer,
                ..
            })
        ),
        "the drained maker must be out for an unpriceable offer, got {:?}",
        drained
    );
    info!("OpenSwap failed as expected: {err:?}");

    info!("Adding sufficient funds to maker to perform a swap and avoid low swap liquidity");
    world.fund_makers_default();

    // The offerbook still holds the drained max_size=0 offer fetched moments
    // ago, and a sync round would skip re-polling it while it is within
    // OFFER_MAX_AGE_BEFORE_REFRESH, which is 10s for tests. Poll this maker directly so selection sees
    // the re-funded liquidity.
    world
        .taker()
        .inner()
        .poll_maker(world.makers()[0].address())
        .expect("re-poll of the re-funded maker should succeed");

    // Attempt the swap again, it should succeed
    world
        .taker_mut()
        .swap(params)
        .expect("the swap should succeed after re-funding");
}

fn drain_maker_liquidity_after_fidelity(maker: &MakerServer, bitcoind: &bitcoind::BitcoinD) {
    let secp = Secp256k1::new();
    let keypair = bitcoin::key::Keypair::from_secret_key(&secp, &SecretKey::new(&mut OsRng));
    let (xonly, _) = keypair.x_only_public_key();
    let addr = Address::p2tr(&secp, xonly, None, Network::Regtest);
    let coins = maker
        .wallet
        .read()
        .unwrap()
        .list_descriptor_utxo_spend_info();
    let mut wallet = maker.wallet.write().unwrap();
    let tx = wallet
        .spend_from_wallet(MIN_RELAY_FEE_RATE, Destination::Sweep(addr), &coins)
        .unwrap();
    bitcoind.client.send_raw_transaction(&tx).unwrap();
}

/// The taker funds honestly; the hook forges only the SwapDetails
/// declaration, so the maker's own equality check is what refuses.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [behavior],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120), mine(1)],
    swap(protocol = Taproot, sats = 500_000, makers = 1, tx_count = 3),
    cases = [
        /// Same under-delivery on Taproot: the declared amount is exact there too.
        maker_rejects_underdelivered_taproot_amount(
            behavior = TakerBehavior::ForgeBounds(Amount::from_sat(600_000)),
            expected = "does not match negotiated swap amount",
        ),
        /// The taker funds 2 incoming contracts but skews one a sat below the
        /// contract floor, keeping the total exact. The equality and count checks
        /// pass, so only the maker's per-contract floor can refuse.
        maker_rejects_taproot_contract_below_floor(
            behavior = TakerBehavior::SkewSplitBelowFloor,
            expected = "Taproot contract below the contract floor",
        ),
        /// The taker declares 2 incoming contracts but funds 3. The maker priced its
        /// sweep reimbursement on the declared count, so the equality check refuses.
        maker_rejects_wrong_taproot_incoming_count(
            behavior = TakerBehavior::ForgeIncomingCount(2),
            expected = "!= declared incoming count",
        ),
    ],
)]
fn run_taproot_declaration_guard(world: &mut World, expected: &str, params: SwapParams) {
    world.taker_mut().swap_fails(
        params,
        "maker must reject contract data that breaks the declaration",
    );

    assert_log!(world; { has expected });
}

/// A taker holding a single UTXO cannot fund 2 splits, so negotiation plans
/// hop 0 as one split and declares 1. The maker's "with 1 funding txs" log
/// proves the declared count flowed through, and the swap still completes.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [
        // One UTXO, so the hop-0 plan must degrade below the requested tx_count.
        fund_taker_default(1),
        fund_makers_default(),
        start_makers(120),
        mine(1),
    ],
)]
fn one_utxo_taker_completes_degraded_swap(world: &mut World) {
    let params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(500_000), 1)
        .with_tx_count(2)
        .with_required_confirms(1);
    world
        .taker_mut()
        .swap(params)
        .expect("a degraded one-split swap must complete");

    assert_log!(world; { has "with 1 funding txs" });
}

/// A coin the saved hop-0 plan relies on leaves the wallet between
/// `prepare_swap` and `start_swap`. Funding refuses the stale plan before
/// anything is signed or broadcast, and a fresh `prepare_swap` plans from the
/// coins left and completes.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [
        // Two coins of different sizes: the plan takes the smallest that covers
        // the swap, so the 0.01 BTC coin is the planned one.
        fund_taker(1, Amount::from_btc(0.01).unwrap(), AddressType::P2TR),
        fund_taker(1, Amount::from_btc(0.05).unwrap(), AddressType::P2TR),
        fund_makers_default(),
        spawn_ready_makers_and_mine(),
    ],
)]
fn stale_hop0_plan_fails_safely_and_a_fresh_prepare_recovers(world: &mut World) {
    let planned_value = Amount::from_btc(0.01).unwrap();
    let spare_value = Amount::from_btc(0.05).unwrap();
    let params = SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1)
        .with_tx_count(1)
        .with_required_confirms(1);
    let stale = world
        .taker_mut()
        .prepare(params.clone())
        .expect("prepare_swap should succeed");

    // Spend the planned coin away before the swap starts.
    let secp = Secp256k1::new();
    let keypair = bitcoin::key::Keypair::from_secret_key(&secp, &SecretKey::new(&mut OsRng));
    let addr = Address::p2tr(&secp, keypair.x_only_public_key().0, None, Network::Regtest);
    {
        let mut wallet = world.taker().inner().get_wallet().write().unwrap();
        let planned: Vec<_> = wallet
            .list_descriptor_utxo_spend_info()
            .into_iter()
            .filter(|(utxo, _)| utxo.amount == planned_value)
            .collect();
        assert_eq!(planned.len(), 1, "exactly one 0.01 BTC coin to spend");
        let tx = wallet
            .spend_from_wallet(MIN_RELAY_FEE_RATE, Destination::Sweep(addr), &planned)
            .unwrap();
        world.bitcoind().client.send_raw_transaction(&tx).unwrap();
    }
    world.mine(1);
    world.taker().sync();

    // The funding claim checks the plan before anything is signed, so it is
    // the one that refuses a coin that has left the wallet.
    let err = world
        .taker_mut()
        .start(&stale.swap_id)
        .expect_err("a plan whose coin has left the wallet must not fund");
    assert!(
        format!("{err:?}").contains("A planned funding input is no longer free"),
        "Expected the stale-plan refusal, got: {:?}",
        err
    );
    // Nothing was signed or broadcast: only the spare coin is left, untouched.
    assert_balances!(world; { taker: { regular: spare_value, contract: 0 } });

    let report = world
        .taker_mut()
        .swap(params)
        .expect("a fresh prepare_swap plans from the coins left and completes");
    world.taker().sync();
    let after = world.taker().balances();
    assert_taker_report_exact(
        &report,
        Amount::from_sat(500_000),
        spare_value.checked_sub(after.spendable).unwrap(),
    );
}

/// The maker forwards 1,075 sats. Two splits net to 372 each, under the 485
/// taproot floor, but one split nets to 910, so admission must re-plan with one.
/// The taker sends 2,130 so that, less its two 165 sat funding fees, maker 0
/// is declared 1,800.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), spawn_ready_makers_and_mine()],
)]
fn maker_degrades_split_count_when_netting_breaks_the_floor(world: &mut World) {
    let params = SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(2_130), 1)
        .with_tx_count(2)
        .with_required_confirms(1);
    world
        .taker_mut()
        .prepare(params)
        .expect("admission must fall back to one split");
    assert_log!(world; { has "with 1 funding split(s)" });
}

/// The taker's own hop nets its funding fees too. 1,900 sats in three splits
/// nets to 468/468/469, under the 485 sat taproot floor; two splits net to
/// 785/785, so the taker must re-plan with two instead of failing.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), spawn_ready_makers_and_mine()],
)]
fn taker_degrades_split_count_when_netting_breaks_the_floor(world: &mut World) {
    let params = SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(1_900), 1)
        .with_tx_count(3)
        .with_required_confirms(1);
    world
        .taker_mut()
        .prepare(params)
        .expect("the taker must fall back to two splits");
    assert_log!(world; { has "retrying with 2 split(s)" });
}

/// Admission plans but reserves nothing: coins are claimed only at funding, so a
/// second admission on the same liquidity is accepted and nothing stays locked.
#[world_test(
    backend = BitcoindBackend,
    makers = 1,
    takers = [Normal, Normal],
    setup = [
        // Fund two takers with enough for a 1 BTC swap each.
        fund_nth_taker_default(0, 4),
        fund_nth_taker_default(1, 4),
        // Fund the maker with four 0.05 BTC UTXOs. After the fidelity bond, its
        // spendable liquidity is ~15M sats, so two 9M-sat swaps cannot both be
        // funded, while each request is still below the advertised max_size.
        fund_makers_default(),
        start_makers(120),
    ],
)]
fn admission_reserves_no_liquidity(world: &mut World) {
    let maker_addr = world.makers()[0].address();

    // Taker 0 admits a swap with the maker. prepare_swap only negotiates;
    // it does not fund, so the maker reserves nothing yet.
    let first = SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(9_000_000), 1)
        .with_tx_count(1)
        .with_required_confirms(1)
        .with_preferred_makers(vec![maker_addr.clone()]);
    world.takers_mut()[0]
        .prepare(first)
        .expect("first swap should be admitted");

    // Taker 1 asks for the same amount and is admitted too: nothing is locked
    // until one of them funds.
    let second = SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(9_000_000), 1)
        .with_tx_count(1)
        .with_required_confirms(1)
        .with_preferred_makers(vec![maker_addr]);
    world.takers_mut()[1]
        .prepare(second)
        .expect("second swap should be admitted on the same liquidity");
    assert_eq!(
        world.makers()[0].inner().reserved_inputs().unwrap(),
        0,
        "admission must not reserve any input"
    );
}

/// Out-of-bounds swap parameters are refused by the taker's own prepare
/// guards, before any maker is contacted — so this needs no maker at all.
/// The maker's own admission guards stay as defense for clients that skip
/// these checks; `maker_rejects_forged_swap_details_at_admission` exercises
/// those with forged wire values.
#[world_test(
    backend = BitcoindBackend,
    makers = 0,
    takers = [Normal],
    setup = [fund_taker_default(3)],
)]
fn taker_rejects_out_of_bounds_params_at_prepare(world: &mut World) {
    let before = world.balances();
    let params = || SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1);
    let cases: Vec<(SwapParams, String)> = vec![
        (
            params().with_tx_count(0),
            format!(
                "Transaction count 0 is outside the protocol bounds 1..={}",
                MAX_TX_COUNT
            ),
        ),
        (
            params().with_tx_count(MAX_TX_COUNT + 1),
            format!(
                "Transaction count {} is outside the protocol bounds 1..={}",
                MAX_TX_COUNT + 1,
                MAX_TX_COUNT
            ),
        ),
        (
            params().with_max_input_budget(0),
            format!(
                "Max input budget 0 is outside the protocol bounds 1..={}",
                MAX_TX_COUNT
            ),
        ),
        (
            params().with_required_confirms(0),
            "Required confirmations must be at least 1".to_string(),
        ),
        (
            params().with_required_confirms(MAX_ONCHAIN_REQUIRED_CONFIRMS + 1),
            format!("exceed the maximum of {MAX_ONCHAIN_REQUIRED_CONFIRMS}"),
        ),
        (
            params().with_feerate(0),
            format!(
                "Swap feerate 0 sats/vB is below the {} sats/vB relay floor",
                MIN_RELAY_FEE_RATE as u64
            ),
        ),
    ];
    for (params, expected) in cases {
        let error = world
            .taker_mut()
            .prepare(params)
            .expect_err("an out-of-bounds parameter must fail at prepare time");
        assert!(
            format!("{error:?}").contains(&expected),
            "expected '{}', got: {:?}",
            expected,
            error
        );
    }
    // Prepare-time rejections must not spend anything.
    assert_balances!(world, since before; { taker: { loss: 0 } });
}

/// Honest parameters pass the taker's own guards; the behavior hook rewrites
/// exactly one SwapDetails field on the wire, so the refusal must come from
/// the maker's own admission guard — logged as a handler error on the dropped
/// connection. Nothing is funded in any case.
#[world_test(
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        spawn_ready_makers_and_mine(),
    ],
    cases = [
        maker_rejects_forged_swap_details_at_admission(backend = BitcoindBackend),
        /// Same forgeries on Electrum: admission checks the maker's offer and
        /// liquidity against the indexer backend.
        maker_rejects_forged_swap_details_at_admission_electrum(backend = ElectrumBackend),
    ],
)]
fn run_maker_rejects_forged_swap_details_at_admission(world: &mut World) {
    let before = world.balances();
    let preferred = vec![world.makers()[0].address()];
    let params = || {
        SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1)
            .with_tx_count(2)
            .with_required_confirms(1)
            .with_preferred_makers(preferred.clone())
    };
    // The taker funds this hop with 2 contracts, so the shape needs 2 floors in.
    let two_floors =
        2 * min_contract_value_sats(ProtocolVersion::Taproot, MIN_RELAY_FEE_RATE).unwrap();
    let cases: Vec<(TakerBehavior, &str)> = vec![
        (
            TakerBehavior::ForgeBounds(Amount::from_sat(two_floors - 1)),
            "Swap amount below the incoming contract floor",
        ),
        // Enough to cover the incoming contracts, but not our fee, the sweeps and one outgoing contract.
        (
            TakerBehavior::ForgeBounds(Amount::from_sat(two_floors)),
            "Swap amount below the minimum for its shape",
        ),
        (
            TakerBehavior::ForgeFeerate(0),
            "Swap feerate below the relay floor",
        ),
        (
            TakerBehavior::ForgeTxCount(0),
            "Transaction count must be non-zero",
        ),
        (
            TakerBehavior::ForgeTxCount(MAX_TX_COUNT + 1),
            "Transaction count above the protocol maximum",
        ),
        (
            TakerBehavior::ForgeMaxInputBudget(0),
            "Input budget must be non-zero",
        ),
        (
            TakerBehavior::ForgeMaxInputBudget(MAX_TX_COUNT + 1),
            "Input budget above the protocol maximum",
        ),
        (
            TakerBehavior::ForgeIncomingCount(0),
            "Incoming count outside the protocol bounds",
        ),
        (
            TakerBehavior::ForgeIncomingCount(MAX_TX_COUNT + 1),
            "Incoming count outside the protocol bounds",
        ),
    ];
    let log_path = world.taker_log_path();
    for (behavior, expected) in &cases {
        world.taker_mut().set_behavior(*behavior);
        let offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        let error = world
            .taker_mut()
            .prepare(params())
            .expect_err("the maker's admission guard must refuse the forged SwapDetails");
        // Each refusal must surface after its own forgery: two cases share a
        // message, so a whole-log check would let a missing guard pass.
        wait_for_log_after(&log_path, offset, expected, 1, Duration::from_secs(60));
        info!("forged {:?} refused at admission: {:?}", behavior, error);
    }
    world.taker_mut().set_behavior(TakerBehavior::Normal);

    world.shutdown_makers();

    // Nothing was funded: the taker's balance is untouched, and the maker
    // never reserved or spent anything either.
    world.makers()[0].sync();
    assert_balances!(world, since before; {
        taker: { loss: 0 },
        maker: { swap: 0, contract: 0, spendable: 14_999_757 },
    });
}

/// Unfunded admissions are capped apart from funded swaps: they run past the
/// funded cap of 30, and the unfunded cap rejects before any planning runs,
/// which the absence of a planner "cannot fund" log proves.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [
        fund_taker_default(1),
        // 33 UTXOs: the fidelity bond consumes one net (two inputs, one change
        // back), leaving exactly 32 — one per admission's single-input plan.
        fund_makers(33, Amount::from_btc(0.05).unwrap(), AddressType::P2TR),
        spawn_ready_makers_and_mine(),
    ],
)]
fn unfunded_cap_rejects_before_planning(world: &mut World) {
    let maker_addr = world.makers()[0].address();

    let _summary = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1)
                .with_tx_count(1)
                .with_max_input_budget(1)
                .with_required_confirms(1)
                .with_preferred_makers(vec![maker_addr.clone()]),
        )
        .expect("the first admission must succeed");
    let template = world
        .taker()
        .inner()
        .test_current_swap_details(0)
        .expect("the negotiated SwapDetails rebuild");

    // Admissions 2..=32: the negotiated terms under fresh ids. Those past the
    // 30th prove unfunded admissions do not fill the funded cap, at both the
    // early check and the re-check under the inserting guard.
    for n in 1..32u64 {
        let mut details = template.clone();
        details.id = format!("{:016x}", n);
        match world
            .taker()
            .inner()
            .test_send_swap_details(&maker_addr, &details)
            .expect("every admission must get an answer")
        {
            openswap::protocol::common_messages::MakerToTakerMessage::AckSwapDetails(ack) => {
                assert!(
                    ack.tweakable_point.is_some(),
                    "admission {} must be accepted below the unfunded cap",
                    n + 1
                );
            }
            other => panic!("admission {} got unexpected response: {:?}", n + 1, other),
        }
    }

    // The 33rd admission is refused at the unfunded cap.
    let mut details = template.clone();
    details.id = format!("{:016x}", 32u64);
    match world
        .taker()
        .inner()
        .test_send_swap_details(&maker_addr, &details)
        .expect("the capped admission must still get an answer")
    {
        openswap::protocol::common_messages::MakerToTakerMessage::AckSwapDetails(ack) => {
            assert!(
                ack.tweakable_point.is_none(),
                "the 33rd admission must be rejected at the unfunded cap"
            );
        }
        other => panic!("the capped admission got unexpected response: {:?}", other),
    }

    assert_log!(world; {
        has "0 funded (cap 30), 32 unfunded (cap 32)",
        // The cap must fire before the planner runs.
        lacks "Rejecting swap at admission",
    });
}

/// A swap id that is not 16 hex characters is refused at admission and never
/// held: each live id stays resident for the idle window, so an oversized one
/// would pin memory without funding anything.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [fund_taker_default(1), fund_makers_default(), spawn_ready_makers_and_mine()],
)]
fn malformed_swap_id_is_refused_and_not_held(world: &mut World) {
    let maker_addr = world.makers()[0].address();

    world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1)
                .with_tx_count(1)
                .with_required_confirms(1)
                .with_preferred_makers(vec![maker_addr.clone()]),
        )
        .expect("an honest admission must succeed");
    let template = world
        .taker()
        .inner()
        .test_current_swap_details(0)
        .expect("the negotiated SwapDetails rebuild");
    assert!(world.makers()[0]
        .inner()
        .has_ongoing_swap(&template.id)
        .unwrap());

    let log_path = world.taker_log_path();
    for id in [
        "a".repeat(64 * 1024),
        "0123456789abcdef0".to_string(),
        "0123456789abcde".to_string(),
        "0123456789abcdeg".to_string(),
    ] {
        let offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        let mut details = template.clone();
        details.id = id.clone();
        match world
            .taker()
            .inner()
            .test_send_swap_details(&maker_addr, &details)
            .expect("the malformed admission must still get an answer")
        {
            openswap::protocol::common_messages::MakerToTakerMessage::AckSwapDetails(ack) => {
                assert!(
                    ack.tweakable_point.is_none(),
                    "a {}-byte swap id must be rejected",
                    id.len()
                );
            }
            other => panic!(
                "the malformed admission got unexpected response: {:?}",
                other
            ),
        }
        wait_for_log_after(
            &log_path,
            offset,
            &format!("swap id is not 16 hex characters ({} bytes)", id.len()),
            1,
            Duration::from_secs(60),
        );
        assert!(
            !world.makers()[0].inner().has_ongoing_swap(&id).unwrap(),
            "a rejected {}-byte swap id must not be held",
            id.len()
        );
    }
}

/// A maker above the confirmation cap is refused on its fresh offer when it is
/// named by address, both in the route and as the only spare.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [AckWithForeignPoint, Normal],
    maker_confirms = [1, MAX_ONCHAIN_REQUIRED_CONFIRMS + 1],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), spawn_ready_makers_and_mine()],
)]
fn named_makers_above_the_confirmation_cap_are_refused(world: &mut World) {
    let addresses: Vec<String> = world.makers().iter().map(|m| m.address()).collect();
    // Maker 0 fails at its Ack, so the second route falls back to the spare.
    for route in [vec![addresses[1].clone()], addresses.clone()] {
        let error = world
            .taker_mut()
            .prepare(
                SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1)
                    .with_tx_count(1)
                    .with_required_confirms(1)
                    .with_preferred_makers(route),
            )
            .expect_err("a maker above the cap must be refused");
        assert!(
            format!("{error:?}").contains("requires 4 confirmations"),
            "unexpected error: {:?}",
            error
        );
    }
    let substitution = format!("Substituting maker 0 with spare at {}", addresses[1]);
    assert_log!(world; { count(&substitution) == 1 });
}

/// A maker that raises its depth between prepare and start, and still admits
/// the same plan, gets the new depth, or is refused if that is above the cap.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), spawn_ready_makers_and_mine()],
)]
fn readmission_uses_the_makers_new_confirmation_depth(world: &mut World) {
    let params = SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1)
        .with_tx_count(2)
        .with_required_confirms(1)
        .with_preferred_makers(vec![world.makers()[0].address()]);
    let prepare_then_raise_depth = |world: &mut World, confirms| {
        let summary = world.taker_mut().prepare(params.clone()).unwrap();
        world.shutdown_maker(0);
        let mut config = world.makers()[0].inner().config.clone();
        config.password = Some("integration-test".to_string());
        config.required_confirms = confirms;
        world.drop_makers();
        world.adopt_makers([Arc::new(MakerServer::init(config).unwrap())]);
        world.spawn_maker(0);
        world.wait_for_first_makers_setup(1, 120);
        summary.swap_id
    };

    let swap_id = prepare_then_raise_depth(world, MAX_ONCHAIN_REQUIRED_CONFIRMS);
    let mark = log_mark(&*world) as usize;
    world
        .taker_mut()
        .start(&swap_id)
        .expect("a depth within the cap must be honoured");
    // The first wait is the taker's own, before it hands the maker the batch.
    let log = std::fs::read_to_string(world.taker_log_path()).unwrap();
    let first_wait = log[mark..]
        .lines()
        .find(|line| line.contains("confirmation(s) on 2 transaction(s)"))
        .unwrap();
    assert!(
        first_wait.contains("Waiting for 3 confirmation(s)"),
        "{}",
        first_wait
    );

    let swap_id = prepare_then_raise_depth(world, MAX_ONCHAIN_REQUIRED_CONFIRMS + 1);
    world.taker().sync();
    let before = world.balances();
    let error = world
        .taker_mut()
        .start(&swap_id)
        .expect_err("a depth above the cap must stop the swap");
    assert!(
        format!("{error:?}").contains("requires 4 confirmations"),
        "unexpected error: {:?}",
        error
    );
    // The taker funded nothing.
    assert_balances!(world, since before; { taker: { contract: 0, loss: 0 } });
}

/// A maker that re-admits a drained swap with a different plan shape fails
/// the taker's re-check, before the taker funds anything.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), spawn_ready_makers_and_mine()],
)]
fn readmission_with_a_new_shape_fails_before_funding(world: &mut World) {
    let summary = world
        .taker_mut()
        .prepare(
            SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 1)
                .with_tx_count(2)
                .with_required_confirms(1),
        )
        .expect("the maker must admit the swap");
    assert_log!(world; { has "with 2 funding split(s)" });

    // Leave the maker one coin, so a fresh plan can have only one split.
    let maker = world.makers()[0].inner();
    let spendable = maker
        .wallet
        .read()
        .unwrap()
        .get_balances()
        .unwrap()
        .spendable;
    let external = world
        .bitcoind()
        .client
        .get_new_address(None, None)
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap();
    maker
        .wallet
        .write()
        .unwrap()
        .send_to_address(
            spendable.to_sat() - 700_000,
            external.to_string(),
            Some(MIN_RELAY_FEE_RATE),
            None,
        )
        .unwrap();
    world.mine(1);
    world.sync_makers();

    wait_logged!(
        world,
        "Released idle unfunded swap",
        Duration::from_secs(400)
    );
    let before = world.balances();
    let error = world
        .taker_mut()
        .start(&summary.swap_id)
        .expect_err("a changed plan shape must stop the swap");
    assert!(
        format!("{error:?}").contains("no longer holds this swap's plan"),
        "unexpected error: {:?}",
        error
    );
    // The taker funded nothing.
    assert_balances!(world, since before; { taker: { contract: 0, loss: 0 } });
}

//! Tests UTXO behavior across swap rounds.
//! This includes:
//! - Address grouping behavior (coin selection prefers grouped UTXOs)
//! - Separated UTXO coin selection (regular vs swap UTXOs are not mixed)
//! - Manual coin selection with regular/swap coin clause testing

use bitcoin::{blockdata::constants::COINBASE_MATURITY, Amount, OutPoint};
use bitcoind::bitcoincore_rpc::RpcApi;
use log::info;
use openswap::{
    protocol::common_messages::ProtocolVersion,
    taker::SwapParams,
    utill::{funding_fee_policy_sats, sweep_fee_policy_sats, MIN_RELAY_FEE_RATE, NO_SHUTDOWN},
    wallet::{AddressType, AnyBlockchain, UTXOSpendInfo, Wallet, WalletError},
};
use std::{collections::HashSet, thread, time::Duration};
use zeroize::Zeroizing;

use crate::test_framework::*;

#[world_test(backend = ElectrumBackend)]
fn electrum_excludes_immature_mining_rewards(node: &mut Node) {
    let config = node.backend_config::<ElectrumBackend>("coinbase-maturity");
    let mut wallet = Wallet::init(
        &node.temp_dir().join("coinbase-maturity"),
        AnyBlockchain::from_config(&config).unwrap(),
        Zeroizing::new("integration-test".to_string()),
    )
    .unwrap();
    let client = &node.bitcoind().client;
    let payment = Amount::from_sat(20_000);
    let payment_addr = wallet.get_next_external_address(AddressType::P2TR).unwrap();
    let reward_addr = wallet.get_next_external_address(AddressType::P2TR).unwrap();
    send_to_address(node.bitcoind(), &payment_addr, payment);
    let block = client.generate_to_address(1, &reward_addr).unwrap()[0];
    let block = client.get_block(&block).unwrap();
    let reward_tx = &block.txdata[0];
    let reward = reward_tx.output[0].value;
    let reward_outpoint = OutPoint::new(reward_tx.compute_txid(), 0);

    let mut check = |reward_is_spendable: bool| {
        let tip = client.get_block_count().unwrap();
        wait_until!(Duration::from_secs(30), "electrs to reach the Core tip", {
            let _ = node.electrsd().trigger();
            wallet.chain_tip().is_ok_and(|(height, _)| height == tip)
        });
        wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
        let balance = wallet.get_balances().unwrap().spendable;
        let selected = wallet.coin_select(
            Amount::from_sat(10_000),
            MIN_RELAY_FEE_RATE,
            AddressType::P2TR,
            Some(vec![reward_outpoint]),
            None,
        );
        if reward_is_spendable {
            assert_eq!(balance, payment + reward);
            let coins = selected.unwrap();
            assert_eq!(coins.len(), 1);
            assert_eq!(
                OutPoint::new(coins[0].0.txid, coins[0].0.vout),
                reward_outpoint
            );
        } else {
            assert_eq!(balance, payment);
            assert!(selected.is_err());
        }
    };

    check(false);
    node.mine(u64::from(COINBASE_MATURITY - 1));
    check(false);
    node.mine(1);
    check(true);
}

// Test data: Create addresses with different UTXO patterns
const UTXO_SETUP: &[(u8, &[f64])] = &[
    (1, &[0.2, 0.2, 0.2]),
    (2, &[0.5, 0.2]),
    (3, &[0.1]),
    (4, &[0.3]),
    (5, &[0.5]),
];

// Test scenarios: (target, expected_utxos, name, description)
const TEST_CASES: &[(f64, &[f64], &str, &str)] = &[
    (
        0.4,
        &[0.2, 0.2, 0.2],
        "Case 1: Low target",
        "Should select 0.6 BTC group (smallest that covers target+fees)",
    ),
    (
        0.65,
        &[0.2, 0.2, 0.2, 0.5, 0.2],
        "Case 2: Above 0.6 BTC",
        "Should select 0.7 BTC group (0.6 BTC insufficient for target+fees)",
    ),
    (
        1.0,
        &[0.2, 0.2, 0.2, 0.5, 0.2],
        "Case 3: Between single groups",
        "Should select both groups (1.3 BTC total)",
    ),
    (
        1.5,
        &[0.2, 0.2, 0.2, 0.5, 0.2, 0.3],
        "Case 4: Above both groups",
        "Should select both groups + additional UTXOs",
    ),
    (
        2.1,
        &[0.2, 0.2, 0.2, 0.5, 0.2, 0.1, 0.3, 0.5],
        "Case 5: Select all UTXOs",
        "Should select all available UTXOs (2.1 BTC total)",
    ),
];

#[world_test(
    backend = BitcoindBackend,
    // One maker: no swap needed, just wallet testing.
    makers = 1,
    takers = [Normal],
)]
fn address_grouping_behavior(world: &mut World) {
    let bitcoind = world.bitcoind();
    let maker = world.makers()[0].inner();

    println!("=== UTXO Setup ===");

    let mut addresses = std::collections::HashMap::new();

    // Create the UTXO structure
    for &(addr_id, amounts) in UTXO_SETUP {
        let address = addresses.entry(addr_id).or_insert_with(|| {
            maker
                .wallet
                .write()
                .unwrap()
                .get_next_external_address(AddressType::P2TR)
                .unwrap()
        });

        if amounts.len() > 1 {
            println!(
                "Creating grouped address {addr_id} with {} UTXOs:",
                amounts.len()
            );
        } else {
            println!("Creating independent address {addr_id} with 1 UTXO:");
        }

        // Send BTC to each address according to the setup
        for &amount in amounts {
            send_to_address(bitcoind, address, Amount::from_btc(amount).unwrap());
            generate_blocks(bitcoind, 1);
            println!("  Added {amount} BTC to address {addr_id}");
        }
    }

    // Sync wallet to see all the UTXOs we just created
    {
        let mut wallet = maker.wallet.write().unwrap();
        wallet.sync_and_save(&openswap::utill::NO_SHUTDOWN).unwrap();
    }

    println!("\n=== Available UTXO Summary ===");
    let total_available: f64 = UTXO_SETUP
        .iter()
        .flat_map(|(_, amounts)| amounts.iter())
        .sum();
    println!("TOTAL AVAILABLE: {total_available} BTC");

    println!("\n=== Strategic Address Grouping Test Cases ===");

    // Test each scenario to validate the smart address grouping algorithm
    for &(target_btc, expected_utxos, case_name, expected_behavior) in TEST_CASES {
        println!("\n--- {case_name} ---");
        println!("Target amount: {target_btc} BTC");
        println!("Expected: {expected_behavior}");

        let wallet = maker.wallet.read().unwrap();
        let target_amount = Amount::from_btc(target_btc).unwrap();

        // Call the coin selection algorithm we're testing
        let selected_utxos = wallet
            .coin_select(
                target_amount,
                MIN_RELAY_FEE_RATE,
                AddressType::P2TR,
                None,
                None,
            )
            .unwrap();

        let selected_amounts: Vec<f64> = selected_utxos
            .iter()
            .map(|(utxo, _)| utxo.amount.to_btc())
            .collect();
        let total_selected: f64 = selected_amounts.iter().sum();

        println!("SELECTED UTXOs: {selected_amounts:?} BTC");
        println!("TOTAL SELECTED: {total_selected} BTC");
        println!("UTXO COUNT: {}", selected_utxos.len());

        // Convert expected UTXOs to sorted vec for comparison
        let mut expected_sorted = expected_utxos.to_vec();
        expected_sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let mut selected_sorted = selected_amounts;
        selected_sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

        // Assert exact UTXO match
        assert_eq!(
            selected_sorted, expected_sorted,
            "UTXO mismatch! Expected {expected_sorted:?}, got {selected_sorted:?}"
        );

        // Additional validation: ensure selection can actually cover target + reasonable fees
        let reasonable_fee_estimate = 0.001;
        assert!(
            total_selected >= target_btc + reasonable_fee_estimate,
            "Selection {} BTC insufficient for target {} BTC + reasonable fees",
            total_selected,
            target_btc
        );
        println!("Test passed - correct UTXOs selected");
    }

    println!("\n=== Test Completed Successfully ===");
    println!("All address grouping scenarios work correctly");
}

#[world_test(
    backend = BitcoindBackend,
    makers = 2,
    takers = [Normal],
    setup = [
        fund_taker(6, Amount::from_btc(0.1).unwrap(), AddressType::P2TR), // 60M sats total
        fund_makers(6, Amount::from_btc(0.1).unwrap(), AddressType::P2TR), // 60M sats total
        start_makers_without_sync(120),
    ],
)]
fn separated_utxo_coin_selection(world: &mut World) {
    // Perform openswap to create swap coins
    info!("Performing openswap to create swap coins");
    let swap_params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(35000000), 2)
        .with_tx_count(1)
        .with_required_confirms(1);

    world
        .taker_mut()
        .swap(swap_params)
        .expect("openswap should succeed");

    // Sync both maker wallets
    world.sync_makers();

    println!("=== Testing Separated UTXO Coin Selection ===");

    // Test with the first maker
    let maker = world.makers()[0].inner();

    {
        let wallet = maker.wallet.read().unwrap();
        let balances = wallet.get_balances().unwrap();

        println!("=== Current Wallet Balances ===");
        println!("Regular: {} sats", balances.regular.to_sat());
        println!("Swap: {} sats", balances.swap.to_sat());
        println!("Total Spendable: {} sats", balances.spendable.to_sat());

        // Test Case 1: Target < regular (should use only regular UTXOs)
        let target_1 = Amount::from_sat(11000000); // 11M sats
        println!("\n--- Test Case 1: Regular UTXOs Only ---");
        println!("Target: {} sats (< regular)", target_1.to_sat());

        let result_1 =
            wallet.coin_select(target_1, MIN_RELAY_FEE_RATE, AddressType::P2TR, None, None);
        assert!(
            result_1.is_ok(),
            "Test Case 1 failed: Expected success but got error: {:?}",
            result_1.err()
        );
        let selection_1 = result_1.unwrap();
        println!("Selected {} UTXOs", selection_1.len());
        assert!(
            !selection_1.is_empty(),
            "Test Case 1: Expected non-empty selection"
        );
        // Regular is tried first, so swapping the pool order would pull swap coins here.
        assert!(
            selection_1
                .iter()
                .all(|(_, info)| matches!(info, UTXOSpendInfo::SeedCoin { .. })),
            "Test Case 1: Expected only regular (SeedCoin) UTXOs, got {:?}",
            selection_1
        );

        // Test Case 2: regular < target < swap (should use only swap UTXOs)
        let target_2 = Amount::from_sat(28000000); // 28M sats
        println!("\n--- Test Case 2: Swap UTXOs Only ---");
        println!(
            "Target: {} sats (regular insufficient, swap sufficient)",
            target_2.to_sat()
        );

        let result_2 =
            wallet.coin_select(target_2, MIN_RELAY_FEE_RATE, AddressType::P2TR, None, None);
        assert!(
            result_2.is_ok(),
            "Test Case 2 failed: Expected success but got error: {:?}",
            result_2.err()
        );
        let selection_2 = result_2.unwrap();
        println!("Selected {} UTXOs", selection_2.len());
        assert!(
            !selection_2.is_empty(),
            "Test Case 2: Expected non-empty selection"
        );
        assert!(
            selection_2
                .iter()
                .all(|(_, info)| matches!(info, UTXOSpendInfo::SweptCoin { .. })),
            "Test Case 2: Expected only swap (SweptCoin) UTXOs, got {:?}",
            selection_2
        );

        // Test Case 3: target > max(regular, swap) but < (regular + swap) (should fail - no mixing)
        let target_3 = Amount::from_sat(46000000); // 46M sats
        println!("\n--- Test Case 3: Mixing Should Fail ---");
        println!(
            "Target: {} sats (> both individual amounts but < total)",
            target_3.to_sat()
        );

        let result_3 =
            wallet.coin_select(target_3, MIN_RELAY_FEE_RATE, AddressType::P2TR, None, None);
        assert!(
            result_3.is_err(),
            "Test Case 3 failed: Expected error but got success with {} UTXOs",
            result_3.as_ref().unwrap().len()
        );

        let error = result_3.unwrap_err();
        match &error {
            WalletError::InsufficientFund {
                available,
                required,
            } => {
                println!("Correctly failed with InsufficientFund");
                println!("   Available: {available} sats, Required: {required} sats");
                assert_eq!(*required, target_3.to_sat() + 112); // Should include the estimated fee
                assert_eq!(*available, balances.swap.to_sat());
                println!("Confirmed: Only swap balance reported in insufficient funds error");
            }
            _ => panic!(
                "Test Case 3: Expected WalletError::InsufficientFund, got: {:?}",
                error
            ),
        }
    }

    // Now fund regular UTXOs and retry - should work
    println!("\n--- Test Case 3: Add Regular Funds and Retry ---");

    // Fund the Maker with enough to cover the target (30M SATS)
    world.fund_makers(1, Amount::from_sat(30000000), AddressType::P2TR);

    // Generate blocks to confirm
    world.mine(3);

    // Sync wallet and retry
    {
        let mut wallet = maker.wallet.write().unwrap();
        wallet.sync_and_save(&openswap::utill::NO_SHUTDOWN).unwrap();
        let updated_balances = wallet.get_balances().unwrap();

        println!("Updated balances after funding:");
        println!("  Regular: {} sats", updated_balances.regular.to_sat());
        println!("  Swap: {} sats", updated_balances.swap.to_sat());

        // Now retry the same target - should succeed with regular UTXOs only
        let target_3 = Amount::from_sat(46000000); // Same target
        println!("Retrying coin selection with additional regular funds...");
        let result_3_retry =
            wallet.coin_select(target_3, MIN_RELAY_FEE_RATE, AddressType::P2TR, None, None);
        assert!(
            result_3_retry.is_ok(),
            "Test Case 3 retry failed: Expected success with additional regular funds, got: {:?}",
            result_3_retry.err()
        );

        let selection_3_retry = result_3_retry.unwrap();
        assert!(
            selection_3_retry
                .iter()
                .all(|(_, info)| matches!(info, UTXOSpendInfo::SeedCoin { .. })),
            "Test Case 3 retry: Expected only regular (SeedCoin) UTXOs, got {:?}",
            selection_3_retry
        );
        println!(
            "Successfully selected {} UTXOs with additional regular funds",
            selection_3_retry.len()
        );
        println!("Confirmed: Works after funding regular UTXOs");
    }

    println!("\n=== Test Completed Successfully ===");
}

#[world_test(
    backend = BitcoindBackend,
    makers = 2,
    takers = [Normal],
)]
fn manual_coinselection(world: &mut World) {
    let amounts: Vec<u64> = vec![
        90_283, 150_813, 212_842, 185_372, 478_324, 314_332, 136_414, 23_894, 10_000,
    ];

    for &amount in &amounts {
        let addr = world
            .taker()
            .inner()
            .get_wallet()
            .write()
            .unwrap()
            .get_next_external_address(AddressType::P2TR)
            .unwrap();
        send_to_address(world.bitcoind(), &addr, Amount::from_sat(amount));
        world.mine(1);
    }

    // Fund the makers with 3 utxos of 0.05 btc each
    world.fund_makers(3, Amount::from_btc(0.05).unwrap(), AddressType::P2TR);

    world.start_makers_without_sync(120);

    world.taker().sync();

    let all_utxos = world
        .taker()
        .inner()
        .get_wallet()
        .read()
        .unwrap()
        .list_all_utxo();

    // Manual selection caps the funding pool at the selected coins, so they
    // must cover the 0.01 BTC swap alone: the first seven sum to 1,568,380
    // sats against a 1,000,165 requirement. The remaining two (23,894 and
    // 10,000 sats) must come through the swap untouched.
    let manually_selected_utxos: Vec<OutPoint> = amounts
        .iter()
        .take(7)
        .cloned()
        .collect::<Vec<u64>>()
        .iter()
        .filter_map(|&target_amount| {
            all_utxos
                .iter()
                .find(|utxo| utxo.amount.to_sat() == target_amount)
                .map(|utxo| OutPoint::new(utxo.txid, utxo.vout))
        })
        .collect();

    println!(
        "Test 1 : Selected {} UTXOs manually:",
        manually_selected_utxos.len()
    );

    for outpoint in &manually_selected_utxos {
        println!(" - {outpoint}");
    }

    let swap_params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_btc(0.01).unwrap(), 2)
        .with_tx_count(1)
        .with_required_confirms(1)
        .with_utxos(manually_selected_utxos.clone());

    world
        .taker_mut()
        .swap(swap_params)
        .expect("the swap must complete funded only by the selected coins");

    // After Swap is done, wait for maker threads to conclude.
    world.shutdown_makers();

    info!("All openswaps processed successfully. Transaction complete.");

    thread::sleep(Duration::from_secs(10));

    // Sync taker wallet to get the latest UTXO state after swap
    world.taker().sync();

    for maker in world.makers() {
        maker.sync();
    }

    let taker = world.taker().inner();

    // Manual selection caps the funding pool at the selected coins; the plan
    // still picks the fewest of them that cover the spend. The cap is the
    // guarantee: the two coins left out must survive, and the completed swap
    // proves the selected pool alone covered it.
    let remaining_utxos: Vec<OutPoint> = taker
        .get_wallet()
        .read()
        .unwrap()
        .list_all_utxo()
        .iter()
        .map(|utxo| OutPoint::new(utxo.txid, utxo.vout))
        .collect();

    let unselected_utxos: Vec<OutPoint> = all_utxos
        .iter()
        .map(|utxo| OutPoint::new(utxo.txid, utxo.vout))
        .filter(|op| !manually_selected_utxos.contains(op))
        .collect();
    assert_eq!(unselected_utxos.len(), 2);
    assert!(
        unselected_utxos
            .iter()
            .all(|op| remaining_utxos.contains(op)),
        "unselected coins must come through the swap untouched"
    );

    let selected_spent = manually_selected_utxos
        .iter()
        .filter(|op| !remaining_utxos.contains(op))
        .count();
    assert!(
        selected_spent > 0,
        "the swap must have drawn from the selected coins"
    );
    println!(
        "\nTest 1 : the swap spent {selected_spent} of {} selected UTXOs and touched nothing else",
        manually_selected_utxos.len()
    );

    println!("\n === Post-Swap UTXO Analysis ===");

    // Get regular UTXOs (SeedCoin)
    let regular_utxos = taker
        .get_wallet()
        .read()
        .unwrap()
        .list_descriptor_utxo_spend_info();
    println!("\nRegular UTXOs: {}", regular_utxos.len());

    for (utxo, spend_info) in &regular_utxos {
        println!(
            " - Regular UTXO: {} sats ({})",
            utxo.amount.to_sat(),
            spend_info
        );
    }

    // Get swept incoming swap UTXOs
    let swept_utxos = taker
        .get_wallet()
        .read()
        .unwrap()
        .list_swept_incoming_swap_utxos();

    println!("\nSwept Swap UTXOs: {}", swept_utxos.len());

    for (utxo, spend_info) in &swept_utxos {
        println!(
            " - Swept UTXO: {} sats ({})",
            utxo.amount.to_sat(),
            spend_info
        );
    }

    // Summary of UTXO distribution
    let total_regular = regular_utxos
        .iter()
        .map(|(u, _)| u.amount.to_sat())
        .sum::<u64>();
    let total_swept = swept_utxos
        .iter()
        .map(|(u, _)| u.amount.to_sat())
        .sum::<u64>();

    println!("\n === UTXO Distribution Summary ===");

    println!(
        "\nRegular UTXOs: {} sats ({} UTXOs)",
        total_regular,
        regular_utxos.len()
    );

    println!(
        "\nSwept UTXOs: {} sats ({} UTXOs)",
        total_swept,
        swept_utxos.len()
    );

    println!(
        "\nTaker Wallet Balances: {:?}",
        taker.get_wallet().read().unwrap().get_balances()
    );

    println!(
        "\nTest 2: Regular and Swap Coin Selection Testing in conjunction with Manual Selection"
    );

    /*
    ===========================================================================================================================================
    UTXO Selection Test Cases -> Swap(900k~) > Regular(600k~) for this test
    ===========================================================================================================================================

    Index | Test_Case        | Condition                               | Target   | Manual | Expected Behaviour
    -----------------------------------------------------------------------------------------------------------------------
    2a    | Enough Regular   | amount < regular total                  | 400,000  | R      | Ok
    2b    | Enough Swap      | regular total < amount < swap total     | 700,000  | S      | Ok
    2c    | Both Enough      | amount < regular total < swap total     | 500,000  | None   | Ok -> Chooses R by default
    2d    | Not Enough Swap  | amount > swap total                     | 1,000,000| S      | Error -> insufficient funds
    2e    | Not Enough Reg   | amount > regular total                  | 1,000,000| R      | Error -> insufficient funds
    2f    | Mixed            | amount < (regular + swap)               | 900,000  | R + S  | Error -> Cannot be mixed
    -----------------------------------------------------------------------------------------------------------------------

    Legend:
    R = Regular UTXOs
    S = Swap UTXOs

    ===========================================================================================================================================
    */

    let test_cases = vec![
        // (test_name, target_amount, manual_selection_type, expected_result)
        ("2a: Enough Regular", 400_000, "R", "Ok"),
        ("2b: Enough Swap", 700_000, "S", "Ok"),
        ("2c: Both Enough (Auto)", 500_000, "None", "Ok"),
        ("2d: Not Enough Swap", 1_000_000, "S", "Error"),
        ("2e: Not Enough Regular", 1_000_000, "R", "Error"),
        ("2f: Mixed Selection", 900_000, "R+S", "Error"),
    ];

    for (test_name, target_amount, selection_type, expected) in test_cases {
        println!("\n--- Testing {test_name} ---");

        println!("Amount: {target_amount} sats, Selection: {selection_type}, Expected: {expected}");

        let target_amount = Amount::from_sat(target_amount);
        let manual_outpoints = match selection_type {
            "R" => {
                let regular_outpoints: Vec<OutPoint> = regular_utxos
                    .iter()
                    .map(|(utxo, _)| OutPoint::new(utxo.txid, utxo.vout))
                    .collect();
                Some(regular_outpoints)
            }
            "S" => {
                let swap_outpoints: Vec<OutPoint> = swept_utxos
                    .iter()
                    .map(|(utxo, _)| OutPoint::new(utxo.txid, utxo.vout))
                    .collect();
                Some(swap_outpoints)
            }
            "R+S" => {
                let mixed_outpoints: Vec<OutPoint> = vec![
                    regular_utxos
                        .first()
                        .map(|(utxo, _)| OutPoint::new(utxo.txid, utxo.vout))
                        .unwrap(),
                    swept_utxos
                        .first()
                        .map(|(utxo, _)| OutPoint::new(utxo.txid, utxo.vout))
                        .unwrap(),
                ];
                Some(mixed_outpoints)
            }
            "None" => None,
            _ => None,
        };

        let result = taker.get_wallet().read().unwrap().coin_select(
            target_amount,
            MIN_RELAY_FEE_RATE,
            AddressType::P2TR,
            manual_outpoints,
            None,
        );
        match (result, expected) {
            (Ok(selection), "Ok") => {
                println!("{test_name}: SUCCESS - Selected {} UTXOs", selection.len());
                for (utxo, spend_info) in &selection {
                    println!(" - {} sats ({})", utxo.amount.to_sat(), spend_info);
                }
                // Manual selection pins the pool; with none, regular is tried first.
                let expect_swept = selection_type == "S";
                assert!(
                    selection.iter().all(|(_, info)| if expect_swept {
                        matches!(info, UTXOSpendInfo::SweptCoin { .. })
                    } else {
                        matches!(info, UTXOSpendInfo::SeedCoin { .. })
                    }),
                    "{}: expected only {} UTXOs, got {:?}",
                    test_name,
                    if expect_swept { "swap" } else { "regular" },
                    selection
                );
                // Same fee model as coin_select: base tx + inputs + one P2TR
                // target output, at the relay feerate in sats per weight unit.
                let weight: u64 = 42
                    + selection
                        .iter()
                        .map(|(_, info)| 164 + info.estimate_witness_size() as u64)
                        .sum::<u64>()
                    + (8 + 1 + 34) * 4;
                let fee = (weight as f64 * MIN_RELAY_FEE_RATE / 4.0).ceil() as u64;
                let total: u64 = selection.iter().map(|(u, _)| u.amount.to_sat()).sum();
                assert!(
                    total >= target_amount.to_sat() + fee,
                    "{}: selected {} sats do not cover target {} + fee {}",
                    test_name,
                    total,
                    target_amount.to_sat(),
                    fee
                );
            }
            (Err(e), "Error") => {
                // Each error case names its own reason; any other error is a bug.
                let error_msg = format!("{e:?}");
                if selection_type == "R+S" {
                    assert!(
                        error_msg.contains("Cannot mix regular and swap UTXOs"),
                        "{}: expected the mixed-selection refusal, got {}",
                        test_name,
                        error_msg
                    );
                } else {
                    assert!(
                        matches!(e, WalletError::InsufficientFund { .. }),
                        "{}: expected InsufficientFund, got {}",
                        test_name,
                        error_msg
                    );
                }
                println!("{test_name}: SUCCESS - {error_msg}");
            }
            (Ok(_), "Error") => {
                panic!(
                    "{}: FAILED - Expected error but selection succeeded!",
                    test_name
                );
            }
            (Err(e), "Ok") => {
                panic!(
                    "{}: FAILED - Expected success but got error: {:?}",
                    test_name, e
                );
            }
            (Err(_), _) | (Ok(_), _) => {
                panic!("{}: FAILED - Unexpected Behaviour", test_name);
            }
        }
    }

    println!("All test cases completed successfully");
}

/// A maker with fragmented liquidity cannot fund the requested 3 splits within
/// the input budget, so the planner degrades to 1 split (6 inputs, the excess
/// over the budget is maker-paid) and the swap still completes. On chain the
/// maker's one funding tx gathers 6 coins, yet its contract output equals
/// the forwardable amount less only the 2-input budget fee: the taker
/// reimburses the budget and the maker pays the excess.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [
        fund_taker_default(3),
        // Bond UTXO is exact (5,000,000 + 243 fee) so no change UTXO joins the
        // pool; liquidity is exactly one 400k UTXO plus six 20k UTXOs.
        fund_makers(1, Amount::from_sat(5_000_243), AddressType::P2TR),
        fund_makers(1, Amount::from_sat(400_000), AddressType::P2TR),
        fund_makers(6, Amount::from_sat(20_000), AddressType::P2TR),
        spawn_ready_makers_and_mine(),
    ],
    swap(protocol = protocol, sats = 500_000, makers = 1, tx_count = 3),
    cases = [
        legacy_swap_completes_with_degraded_splits(protocol = ProtocolVersion::Legacy),
        /// Same fragmented pool on Taproot: admission and funding share the planner
        /// with Legacy, so the same degradation must show on the other protocol.
        taproot_swap_completes_with_degraded_splits(protocol = ProtocolVersion::Taproot),
    ],
)]
fn run_degraded_split_swap(world: &mut World, protocol: ProtocolVersion, params: SwapParams) {
    let swap_start_height = chain_tip(world.bitcoind()) + 1;
    let max_input_budget = params.max_input_budget;

    let mut report = world
        .taker_mut()
        .swap(params)
        .expect("swap must complete with degraded splits");

    let taker_balance = world.taker().balances();
    info!("Degraded-split taker balance: {:?}", taker_balance);

    // The makers sweep their incoming coins after the taker returns; shutting
    // down first could abort those sweeps and starve the wait below.
    world.wait_makers_settled(Duration::from_secs(120));
    world.shutdown_makers();
    if protocol == ProtocolVersion::Legacy {
        // Legacy also reports the message shape: 3 incoming, 1 outgoing.
        assert_log!(world; { has "3 receivers, 1 senders" });
    }

    // 4 funding txs (3 taker splits + 1 maker split), each contract swept
    // once. The contract outputs are the funding outputs the sweeps spend;
    // the rest is change.
    let bitcoind = world.bitcoind();
    let depths = wait_for_tx_depths(bitcoind, swap_start_height, &[4, 4]);
    let swept: HashSet<OutPoint> = depths[1]
        .iter()
        .flat_map(|txid| {
            bitcoind
                .client
                .get_raw_transaction(txid, None)
                .unwrap()
                .input
                .into_iter()
                .map(|input| input.previous_output)
        })
        .collect();
    let contract_outputs = |txid: &bitcoin::Txid| -> Vec<u64> {
        let tx = bitcoind.client.get_raw_transaction(txid, None).unwrap();
        tx.output
            .iter()
            .enumerate()
            .filter(|(vout, _)| swept.contains(&OutPoint::new(*txid, *vout as u32)))
            .map(|(_, out)| out.value.to_sat())
            .collect()
    };
    let input_count = |txid: &bitcoin::Txid| {
        bitcoind
            .client
            .get_raw_transaction(txid, None)
            .unwrap()
            .input
            .len()
    };

    // The taker's 3 splits spend one 0.05 BTC UTXO each; the maker's single
    // split must gather 6 coins of its fragmented pool: the 400k coin plus
    // five 20k ones reach the ~498k forwardable, four would not.
    let (maker_funding, taker_funding): (Vec<_>, Vec<_>) =
        depths[0].iter().partition(|txid| input_count(txid) > 1);
    assert_eq!(
        taker_funding.len(),
        3,
        "the taker must fund with 3 single-input splits"
    );
    assert_eq!(maker_funding.len(), 1, "the maker must fund 1 split");

    // Compare the first hop with the taker's mined splits, ignoring mining order.
    let mut expected: Vec<_> = taker_funding.iter().map(ToString::to_string).collect();
    expected.sort_unstable();
    assert_eq!(report.funding_txids.len(), 1);
    report.funding_txids[0].sort_unstable();
    assert_eq!(report.funding_txids[0], expected);

    let maker_funding = maker_funding[0];
    assert_eq!(
        input_count(maker_funding),
        6,
        "the maker's one split must spend 6 pool coins"
    );

    // Forwardable, as the maker computes it: incoming less the service fee
    // (single hop, so the REFUND_LOCKTIME_BASE of 150 blocks) and the sweep
    // price of the 3 incoming contracts.
    let incoming: u64 = taker_funding
        .iter()
        .map(|txid| {
            let outputs = contract_outputs(txid);
            assert_eq!(outputs.len(), 1, "each taker split carries one contract");
            outputs[0]
        })
        .sum();
    let config = &world.makers()[0].inner().config;
    let service_fee = (config.base_fee as f64
        + incoming as f64 * config.amount_relative_fee_pct / 100.0
        + incoming as f64 * 150.0 * config.time_relative_fee_pct / 100.0)
        .ceil() as u64;
    let sweep_fee = 3 * sweep_fee_policy_sats(protocol, MIN_RELAY_FEE_RATE).unwrap();
    let forwardable = incoming - service_fee - sweep_fee;

    // The taker reimburses the funding fee only up to the input budget, so
    // the contract output is forwardable less the 2-input fee, not the
    // 6-input one; the maker's change pays the rest.
    let budget_fee = funding_fee_policy_sats(
        max_input_budget as usize,
        max_input_budget,
        MIN_RELAY_FEE_RATE,
    )
    .unwrap();
    let maker_contract = contract_outputs(maker_funding);
    assert_eq!(
        maker_contract,
        vec![forwardable - budget_fee],
        "maker contract must be forwardable {forwardable} less the {max_input_budget}-input fee {budget_fee}"
    );
    let (actual_fee, _) = tx_fee_and_vsize(bitcoind, maker_funding);
    assert!(
        actual_fee > budget_fee,
        "the 6-input funding tx must cost more ({}) than the reimbursed {}",
        actual_fee,
        budget_fee
    );
    info!(
        "Degraded split: incoming {incoming}, forwardable {forwardable}, maker contract {}, \
         reimbursed fee {budget_fee}, actual fee {actual_fee}",
        maker_contract[0]
    );
}

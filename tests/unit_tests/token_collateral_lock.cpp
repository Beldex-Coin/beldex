// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// A token registration locks its collateral until a block height. Consensus
// accepts that height only inside a window around "chain height + lock period":
// a floor, so the collateral cannot be locked for less, and a ceiling, so a
// wallet that was told a wrong chain height cannot lock it for years.

#include "gtest/gtest.h"

#include "beldex_economy.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "wallet/wallet2.h"

namespace
{
  constexpr uint64_t HEIGHT = 1'000'000;
  constexpr uint64_t INTENDED = HEIGHT + tokens::REGISTRATION_COLLATERAL_LOCK_BLOCKS;

  TEST(TokenCollateralLock, accepts_the_intended_unlock_height)
  {
    EXPECT_TRUE(tokens::registration_collateral_unlock_height_valid(INTENDED, HEIGHT));
  }

  TEST(TokenCollateralLock, lower_limit_is_the_tolerance)
  {
    const uint64_t min = INTENDED - tokens::REGISTRATION_COLLATERAL_LOCK_TOLERANCE_BLOCKS;
    EXPECT_EQ(min, tokens::registration_collateral_min_unlock_height(HEIGHT));
    EXPECT_TRUE(tokens::registration_collateral_unlock_height_valid(min, HEIGHT));
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(min - 1, HEIGHT));
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(0, HEIGHT));
  }

  TEST(TokenCollateralLock, upper_limit_is_enforced)
  {
    const uint64_t max = INTENDED + tokens::REGISTRATION_COLLATERAL_LOCK_MAX_EXCESS_BLOCKS;
    EXPECT_EQ(max, tokens::registration_collateral_max_unlock_height(HEIGHT));
    EXPECT_TRUE(tokens::registration_collateral_unlock_height_valid(max, HEIGHT));
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(max + 1, HEIGHT));
    // The largest value that still reads as a block height was accepted before.
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(cryptonote::MAX_BLOCK_NUMBER - 1, HEIGHT));
  }

  TEST(TokenCollateralLock, timestamps_are_refused)
  {
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(cryptonote::MAX_BLOCK_NUMBER, HEIGHT));
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(std::numeric_limits<uint64_t>::max(), HEIGHT));
    // Also when the chain itself is close to the largest block number.
    const uint64_t late = cryptonote::MAX_BLOCK_NUMBER - 10;
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(late + tokens::REGISTRATION_COLLATERAL_LOCK_BLOCKS, late));
  }

  // A registration that was valid when it was built stays valid as the chain
  // grows, until the floor passes it: the ceiling only moves up.
  TEST(TokenCollateralLock, stays_valid_while_waiting_in_the_pool)
  {
    for (uint64_t later = 0; later <= tokens::REGISTRATION_COLLATERAL_LOCK_TOLERANCE_BLOCKS; ++later)
      EXPECT_TRUE(tokens::registration_collateral_unlock_height_valid(INTENDED, HEIGHT + later)) << later;
    EXPECT_FALSE(tokens::registration_collateral_unlock_height_valid(
        INTENDED, HEIGHT + tokens::REGISTRATION_COLLATERAL_LOCK_TOLERANCE_BLOCKS + 1));
  }

  cryptonote::transaction tx_with_lock(uint8_t output_index, const std::vector<uint64_t>& unlock_times)
  {
    cryptonote::transaction tx{};
    tx.version = cryptonote::txversion::v4_tx_types;
    tx.type = cryptonote::txtype::register_privacy_token;
    tx.vout.resize(unlock_times.size());
    tx.output_unlock_times = unlock_times;

    cryptonote::tx_extra_collateral_lock lock{};
    lock.amount = 1;
    lock.mask = rct::identity();
    lock.output_index = output_index;
    EXPECT_TRUE(cryptonote::add_collateral_lock_to_tx_extra(tx.extra, lock));
    return tx;
  }

  // What the wallet shows the user is the unlock height of the collateral output
  // the transaction itself declares.
  TEST(TokenCollateralLock, wallet_reads_the_unlock_height_from_the_transaction)
  {
    const auto tx = tx_with_lock(1, {0, INTENDED, 0});
    uint64_t unlock = 0;
    ASSERT_TRUE(tools::wallet2::get_registration_collateral_unlock_height(tx, unlock));
    EXPECT_EQ(INTENDED, unlock);
  }

  TEST(TokenCollateralLock, wallet_reports_a_missing_or_bad_lock)
  {
    uint64_t unlock = 0;

    cryptonote::transaction no_lock{};
    no_lock.version = cryptonote::txversion::v4_tx_types;
    no_lock.vout.resize(1);
    no_lock.output_unlock_times = {INTENDED};
    EXPECT_FALSE(tools::wallet2::get_registration_collateral_unlock_height(no_lock, unlock));

    const auto out_of_range = tx_with_lock(5, {0, INTENDED});
    EXPECT_FALSE(tools::wallet2::get_registration_collateral_unlock_height(out_of_range, unlock));
  }
}

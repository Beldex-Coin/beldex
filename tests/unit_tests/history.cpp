// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#include "gtest/gtest.h"

#include "blockchain_db/history.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_config.h"
#include "cryptonote_core/master_node_rules.h"

#include <limits>
#include <stdexcept>

using namespace cryptonote;

TEST(history, parse)
{
  EXPECT_EQ(parse_history("full"), 0u);
  EXPECT_EQ(parse_history("2w"), 2 * 7 * BLOCKS_PER_DAY);
  EXPECT_EQ(parse_history("10d"), 10 * BLOCKS_PER_DAY);
  EXPECT_EQ(parse_history("240h"), 10 * BLOCKS_PER_DAY);
  EXPECT_EQ(parse_history("1w"), HISTORY_MIN_BLOCKS);
  EXPECT_EQ(parse_history(std::to_string(HISTORY_MIN_BLOCKS)), HISTORY_MIN_BLOCKS);
  EXPECT_EQ(parse_history("1000000"), 1000000u);

  // Shorter than the minimum
  EXPECT_THROW(parse_history("6d"), std::invalid_argument);
  EXPECT_THROW(parse_history(std::to_string(HISTORY_MIN_BLOCKS - 1)), std::invalid_argument);
  EXPECT_THROW(parse_history("0"), std::invalid_argument);

  // Malformed
  for (auto bad : {"", "w", "2x", "2ww", "-2w", "2 w", " 2w", "2w ", "Full", "1.5w", "0x10"})
    EXPECT_THROW(parse_history(bad), std::invalid_argument) << "'" << bad << "'";

  // Overflow
  EXPECT_THROW(parse_history(std::to_string(std::numeric_limits<uint64_t>::max()) + "w"), std::invalid_argument);
  EXPECT_THROW(parse_history("99999999999999999999999"), std::invalid_argument);
}

TEST(history, window)
{
  for (auto nettype : {network_type::MAINNET, network_type::TESTNET, network_type::DEVNET})
  {
    auto hf17 = hard_fork_begins(nettype, hf::hf17_POS);
    ASSERT_TRUE(hf17);

    // A full node keeps everything
    EXPECT_EQ(history_window(nettype, 0, *hf17 + 1000000), 0u);

    // From HF17 on, the minimum is a week of blocks
    EXPECT_EQ(history_minimum(nettype, *hf17), HISTORY_MIN_BLOCKS);
    EXPECT_EQ(history_window(nettype, HISTORY_MIN_BLOCKS, *hf17 + 1000000), HISTORY_MIN_BLOCKS);
    EXPECT_EQ(history_window(nettype, 40320, *hf17 + 1000000), 40320u);

    // Before it, also the longest lookback of adding a block (HF9 stake unlocks, batched
    // governance rewards), with a margin
    uint64_t const lookback = std::max(
        master_nodes::staking_num_lock_blocks(nettype, hf::hf9_master_nodes),
        get_config(nettype).GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS);
    uint64_t const before = history_minimum(nettype, *hf17 - 1);
    EXPECT_GE(before, HISTORY_MIN_BLOCKS);
    EXPECT_GE(before, lookback + HISTORY_LOCK_MARGIN);
    EXPECT_EQ(history_window(nettype, HISTORY_MIN_BLOCKS, *hf17 - 1), before);
    EXPECT_EQ(history_window(nettype, before + 1, *hf17 - 1), before + 1);
  }
}

TEST(history, complete_at)
{
  // Everything kept: always complete
  EXPECT_FALSE(history_complete_at(0, 0, 100));
  EXPECT_FALSE(history_complete_at(0, 500, 100));
  // Nothing dropped yet: the history (whatever there is of it) is all there
  EXPECT_FALSE(history_complete_at(40320, 0, 100));
  // Kept from 1000: the last 40320 blocks are only all there at height 41320
  EXPECT_EQ(history_complete_at(40320, 1000, 20000), 41320u);
  EXPECT_EQ(history_complete_at(40320, 1000, 41319), 41320u);
  EXPECT_FALSE(history_complete_at(40320, 1000, 41320));
  EXPECT_FALSE(history_complete_at(40320, 1000, 1000000));
  // A history so long that its end isn't a height is never complete, whatever the height
  constexpr auto max = std::numeric_limits<uint64_t>::max();
  static_assert(HISTORY_NEVER_COMPLETE == max);
  EXPECT_EQ(history_complete_at(max, 1000, 20000), HISTORY_NEVER_COMPLETE);
  EXPECT_EQ(history_complete_at(max, 1000, max), HISTORY_NEVER_COMPLETE);
  EXPECT_EQ(history_complete_at(max - 999, 1000, max), HISTORY_NEVER_COMPLETE);
  // One whose end is a height is complete there, like any other
  EXPECT_EQ(history_complete_at(max - 1001, 1000, 20000), max - 1);
  EXPECT_FALSE(history_complete_at(max - 1001, 1000, max - 1));
  EXPECT_FALSE(history_complete_at(max - 1000, 1000, max));
}

// Copyright (c) 2026, The Oxen Project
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

#include "history.h"

#include "cryptonote_basic/hardfork.h"
#include "cryptonote_core/master_node_rules.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <limits>
#include <stdexcept>
#include <string>

namespace cryptonote {

using namespace std::literals;

uint64_t history_minimum(network_type nettype, uint64_t height)
{
  auto hf17 = hard_fork_begins(nettype, hf::hf17_POS);
  if (!hf17 || height < *hf17)
  {
    uint64_t const lock_blocks = master_nodes::staking_num_lock_blocks(nettype, hf::hf9_master_nodes);
    uint64_t const governance_blocks = get_config(nettype).GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS;
    return std::max(HISTORY_MIN_BLOCKS, std::max(lock_blocks, governance_blocks) + HISTORY_LOCK_MARGIN);
  }
  return HISTORY_MIN_BLOCKS;
}

uint64_t history_window(network_type nettype, uint64_t history, uint64_t height)
{
  if (history == 0)
    return 0;
  return std::max(history, history_minimum(nettype, height));
}

uint64_t parse_history(std::string_view value)
{
  if (value == "full"sv)
    return 0;

  uint64_t number = 0;
  auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), number);
  std::string_view unit{end, static_cast<size_t>(value.data() + value.size() - end)};
  if (ec != std::errc{} || end == value.data() || unit.size() > 1)
    throw std::invalid_argument{"Invalid history '" + std::string{value} +
        "': expected 'full', a number of blocks, or a duration such as 2w, 10d or 240h"};

  uint64_t blocks = number;
  if (!unit.empty())
  {
    std::chrono::seconds per;
    switch (unit[0])
    {
      case 'w': per = 7 * 24h; break;
      case 'd': per = 24h; break;
      case 'h': per = 1h; break;
      default:
        throw std::invalid_argument{"Invalid history '" + std::string{value} + "': a duration's unit must be w, d or h"};
    }
    // Durations are converted at the 30-second block time of HF17 on: the blocks a history covers
    // are always the most recent ones.
    uint64_t const blocks_per_unit = per / TARGET_BLOCK_TIME;
    if (number > std::numeric_limits<uint64_t>::max() / blocks_per_unit)
      throw std::invalid_argument{"Invalid history '" + std::string{value} + "': too long"};
    blocks = number * blocks_per_unit;
  }
  if (blocks < HISTORY_MIN_BLOCKS)
    throw std::invalid_argument{"Invalid history '" + std::string{value} + "' (" + std::to_string(blocks) +
        " blocks): it must be at least " + std::to_string(HISTORY_MIN_BLOCKS) + " blocks (one week)"};
  return blocks;
}

std::optional<uint64_t> history_complete_at(uint64_t history, uint64_t start, uint64_t height)
{
  if (history == 0 || start == 0)
    return std::nullopt;
  // (A history too long for start + history to fit is never complete.)
  uint64_t const complete = history <= std::numeric_limits<uint64_t>::max() - start
      ? start + history : std::numeric_limits<uint64_t>::max();
  if (height >= complete)
    return std::nullopt;
  return complete;
}

}  // namespace cryptonote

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

#pragma once

#include "cryptonote_config.h"

#include <cstdint>
#include <optional>
#include <string_view>

// How many of the most recent blocks a node keeps the bodies and transactions of.
//
// A node keeping a limited history ("light node") still keeps, for every block, everything that
// validating new blocks and transactions needs: the block index (hash, height, timestamp, weight,
// difficulty, coins generated), every output and key image, every transaction's hash and height,
// the hard fork versions and the master node checkpoints.  What it drops, once a block has left
// the history it keeps, is the block's serialized body and the bodies of the block's transactions
// (with their output index lists): only peers syncing that block, wallets scanning it and
// lookups of old blocks and transactions ever read those.
namespace cryptonote {

// The smallest history a node can be set to keep: one week of 30-second blocks.  From HF17 on,
// every lookback that adding a block makes is far shorter than this (see history_minimum), but
// a rewind of the chain can send the master node list back to its long-term state archive (one
// state stored every 10,000 blocks) and have it replay the blocks from there, up to ~11,500 of
// them; a week leaves room for that.
inline constexpr uint64_t HISTORY_MIN_BLOCKS = 7 * BLOCKS_PER_DAY;

// Kept beyond the longest lookback before HF17, so that small rewinds there never need a block
// that has already been dropped.
inline constexpr uint64_t HISTORY_LOCK_MARGIN = 720;

// The most blocks dropped from the history in one batch: blocks normally leave the history one at
// a time as new ones are added, and anything more (such as everything older than the history when
// a full database is first limited) is dropped in batches of this many.
inline constexpr uint64_t HISTORY_TRIM_BATCH_BLOCKS = 1000;

/// Returns the fewest of the most recent blocks whose bodies and transactions block processing
/// needs while the chain has `height` blocks (that is, while adding the block at `height`): the
/// blocks at heights [height - result, height).
///
/// From HF17 (mainnet height 742,421) on that is HISTORY_MIN_BLOCKS.  Before it, two lookbacks are
/// longer, so it is the longer of them plus HISTORY_LOCK_MARGIN (and at least HISTORY_MIN_BLOCKS):
///
/// - HF9: master node expiry re-reads the registration txs in the block one staking lock period
///   back (`staking_num_lock_blocks`: 21,600 blocks on mainnet before HF17).  For the first lock
///   period of HF9 the block it reads is from before HF9, which is why the longer minimum starts
///   at genesis rather than at HF9.
/// - HF10-HF16: batched governance payouts sum the governance share of every block of the
///   previous governance interval, which takes those blocks' miner txs (5,040 blocks).
///
/// Every other read is much shorter: POS quorum entropy (21 blocks back), state change and
/// checkpoint votes (within VOTE_LIFETIME), flash rollbacks (to the immutable checkpoint) and the
/// master node list's restart replay (up to the short-term state history, 1,440 blocks).  The
/// difficulty, timestamp, weight and emission checks, and the POS round timings (which go back to
/// the block before HF17), read only block index data, which is kept for all heights, so they
/// place no bound on the history.
uint64_t history_minimum(network_type nettype, uint64_t height);

/// Returns how many of the most recent blocks' bodies and transactions a node set to keep
/// `history` blocks keeps while the chain has `height` blocks: the larger of `history` and
/// history_minimum.  A `history` of 0 means all of them (a full node), for which this returns 0.
uint64_t history_window(network_type nettype, uint64_t history, uint64_t height);

/// Parses a --history value: "full" (returned as 0), a number of blocks, or a duration given as a
/// number followed by w, d or h (weeks, days or hours), which is converted to blocks at the
/// target block time.
///
/// @throw std::invalid_argument if the value is not one of those, or is less than
/// HISTORY_MIN_BLOCKS blocks.
uint64_t parse_history(std::string_view value);

/// What history_complete_at() gives for a history that will never be complete: one so long that the
/// height it would be complete at isn't a height.
inline constexpr uint64_t HISTORY_NEVER_COMPLETE = UINT64_MAX;

/// For a database keeping `history` blocks whose oldest kept block body is at `start`, with
/// `height` blocks in the chain: the height the chain has to reach before the database holds that
/// whole history, if it doesn't yet (because the history was made larger than what had been kept
/// until then), or HISTORY_NEVER_COMPLETE.
std::optional<uint64_t> history_complete_at(uint64_t history, uint64_t start, uint64_t height);

}  // namespace cryptonote

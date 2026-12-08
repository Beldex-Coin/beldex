// Copyright (c) 2014-2019, The Monero Project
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
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include <algorithm>
#include <limits>
#include <map>
#include <unordered_set>
#include <optional>
#include <random>
#include "epee/string_tools.h"
#include "common/apply_permutation.h"
#include "common/hex.h"
#include "cryptonote_tx_utils.h"
#include "cryptonote_config.h"
#include "beldex_economy.h"
#include "blockchain.h"
#include "cryptonote_basic/miner.h"
#include "cryptonote_basic/tx_extra.h"
#include "cryptonote_basic/token_descriptor_operation_utils.h"
#include "crypto/crypto.h"
#include "crypto/token_proofs.h"
#include "crypto/hash.h"
#include "ringct/rctSigs.h"
#include "ringct/bulletproofs_plus.h"
#include "multisig/multisig.h"
#include "epee/int-util.h"

using namespace crypto;

namespace cryptonote
{
  //---------------------------------------------------------------
  static void classify_addresses(const std::vector<tx_destination_entry> &destinations, const std::optional<cryptonote::tx_destination_entry>& change_addr, size_t &num_stdaddresses, size_t &num_subaddresses, account_public_address &single_dest_subaddress)
  {
    num_stdaddresses = 0;
    num_subaddresses = 0;
    std::unordered_set<cryptonote::account_public_address> unique_dst_addresses;
    bool change_found = false;
    for(const tx_destination_entry& dst_entr: destinations)
    {
      if (change_addr && *change_addr == dst_entr && !change_found)
      {
        change_found = true;
        continue;
      }
      if (unique_dst_addresses.count(dst_entr.addr) == 0)
      {
        unique_dst_addresses.insert(dst_entr.addr);
        if (dst_entr.is_subaddress)
        {
          ++num_subaddresses;
          single_dest_subaddress = dst_entr.addr;
        }
        else
        {
          ++num_stdaddresses;
        }
      }
    }
    LOG_PRINT_L2("destinations include " << num_stdaddresses << " standard addresses and " << num_subaddresses << " subaddresses");
  }
  //---------------------------------------------------------------
  // A tx carrying privacy-token content must keep the plain tx pubkey R = s*G:
  // the token proof message binds the finalized tx (prefix hash included), and
  // a verifier cannot check the R = s*D compressed form used for a single
  // subaddress destination, so token txs always use the canonical form.
  static bool tx_has_zyphora_content(const beldex_construct_tx_params& tx_params, const std::vector<tx_source_entry>& sources, const std::vector<tx_destination_entry>& destinations)
  {
    return tx_params.tx_type == txtype::register_privacy_token ||
        tx_params.tx_type == txtype::mint_token ||
        std::any_of(sources.begin(), sources.end(), [](const tx_source_entry& s) { return s.is_zyphora(); }) ||
        std::any_of(destinations.begin(), destinations.end(), [](const tx_destination_entry& d) { return d.is_zyphora(); });
  }
  //---------------------------------------------------------------
  // We don't need additional tx keys if:
  //   - all the destinations are standard addresses, or
  //   - there's only one destination which is a subaddress, and the tx pubkey
  //     can be R = s*D for it.
  // A privacy-token tx cannot use R = s*D (see above), so there every
  // subaddress destination needs its own key; with R = s*G alone the recipient
  // derives a*R, the sender derives s*C, and the output is never found.
  static bool need_additional_tx_keys(size_t num_stdaddresses, size_t num_subaddresses, bool has_zyphora_content)
  {
    return num_subaddresses > 0 && (num_stdaddresses > 0 || num_subaddresses > 1 || has_zyphora_content);
  }

  keypair get_deterministic_keypair_from_height(uint64_t height)
  {
    keypair k;

    ec_scalar& sec = k.sec;

    for (int i=0; i < 8; i++)
    {
      uint64_t height_byte = height & ((uint64_t)0xFF << (i*8));
      uint8_t byte = height_byte >> i*8;
      sec.data[i] = byte;
    }
    for (int i=8; i < 32; i++)
    {
      sec.data[i] = 0x00;
    }

    generate_keys(k.pub, k.sec, k.sec, true);

    return k;
  }

  bool get_deterministic_output_key(const account_public_address& address, const keypair& tx_key, size_t output_index, crypto::public_key& output_key)
  {
    crypto::key_derivation derivation{};
    bool r = crypto::generate_key_derivation(address.m_view_public_key, tx_key.sec, derivation);
    CHECK_AND_ASSERT_MES(r, false, "failed to generate_key_derivation(" << address.m_view_public_key << ", " << tx_key.sec << ")");

    r = crypto::derive_public_key(derivation, output_index, address.m_spend_public_key, output_key);
    CHECK_AND_ASSERT_MES(r, false, "failed to derive_public_key(" << derivation << ", " << output_index << ", "<< address.m_spend_public_key << ")");

    return true;
  }

  bool validate_governance_reward_key(uint64_t height, std::string_view governance_wallet_address_str, size_t output_index, const crypto::public_key& output_key, const cryptonote::network_type nettype)
  {
    keypair gov_key = get_deterministic_keypair_from_height(height);

    cryptonote::address_parse_info governance_wallet_address;
    cryptonote::get_account_address_from_str(governance_wallet_address, nettype, governance_wallet_address_str);
    crypto::public_key correct_key;

    if (!get_deterministic_output_key(governance_wallet_address.address, gov_key, output_index, correct_key))
    {
      MERROR("Failed to generate deterministic output key for governance wallet output validation");
      return false;
    }

    return correct_key == output_key;
  }

  
  const uint64_t MASTER_NODE_BASE_REWARD_PERCENTAGE = 95;

  uint64_t governance_reward_formula(uint64_t base_reward, hf hf_version)
  {
    return hf_version >= hf::hf17_POS ? beldex::FOUNDATION_REWARD_HF17 : 0;// governance planned at V17
  }
  
  uint64_t derive_governance_from_block_reward(network_type nettype, const cryptonote::block &block, hf hf_version)
  {
    if (hf_version >= hf::hf17_POS)
      return governance_reward_formula(0, hf_version);
    uint64_t result       = 0;
    uint64_t mnode_reward = 0;
    size_t vout_end     = block.miner_tx.vout.size();
    if (block_has_governance_output(nettype, block))
      --vout_end; // skip the governance output, the governance may be the batched amount. we want the original base reward

    for (size_t vout_index = 1; vout_index < vout_end; ++vout_index)
    {
      tx_out const &output = block.miner_tx.vout[vout_index];
      mnode_reward += output.amount;
    }
    uint64_t base_reward  = mnode_reward * 2; 
    uint64_t governance   = governance_reward_formula(base_reward, hf_version);
    uint64_t block_reward = base_reward - governance;

    uint64_t actual_reward = 0; // sanity check
    for (tx_out const &output : block.miner_tx.vout) actual_reward += output.amount;

    CHECK_AND_ASSERT_MES(block_reward <= actual_reward, false,
        "Rederiving the base block reward from the master node reward "
        "exceeded the actual amount paid in the block, derived block reward: "
        << block_reward << ", actual reward: " << actual_reward);

    result = governance;
    return result;  
  }  

  bool block_has_governance_output(network_type nettype, cryptonote::block const &block)
  {
    bool result = height_has_governance_output(nettype, block.major_version, get_block_height(block));
    return result;
  }

  bool height_has_governance_output(network_type nettype, hf hard_fork_version, uint64_t height)
  {
    if (hard_fork_version < hf::hf17_POS)
      return false;

    if(height == 742425)
    {
      return true;
    }
   
    if (height % cryptonote::get_config(nettype).GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS != 0)
    {
      return false;
    }
    return true;  
  }

  
  uint64_t master_node_reward_formula(uint64_t base_reward, hf hard_fork_version)
  {
    return
      hard_fork_version >= hf::hf17_POS          ? beldex::MN_REWARD_HF17_POS :
      hard_fork_version >= hf::hf11_infinite_staking ? (base_reward / 10) * (MASTER_NODE_BASE_REWARD_PERCENTAGE/10) : // 90% of base reward up until HF15's fixed payout
      0;
  }

  uint64_t get_portion_of_reward(uint64_t portions, uint64_t total_master_node_reward)
  {
    uint64_t hi, lo, rewardhi, rewardlo;
    lo = mul128(total_master_node_reward, portions, &hi);
    div128_64(hi, lo, old::STAKING_PORTIONS, &rewardhi, &rewardlo);
    return rewardlo;
  }

  std::vector<uint64_t> distribute_reward_by_portions(const std::vector<master_nodes::payout_entry>& payout, uint64_t total_reward, bool distribute_remainder)
  {
    uint64_t paid_reward = 0;
    std::vector<uint64_t> result;

    result.reserve(payout.size());
    for (auto const &entry : payout)
    {
      uint64_t reward = get_portion_of_reward(entry.portions, total_reward);
      paid_reward += reward;
      result.push_back(reward);
    }

    if (distribute_remainder && payout.size())
    {
      uint64_t remainder = total_reward - paid_reward;
      result.front() += remainder;
    }

    return result;
  }

  static uint64_t calculate_sum_of_portions(const std::vector<master_nodes::payout_entry>& payout, uint64_t total_master_node_reward)
  {
    uint64_t reward = 0;
    for (auto const &entry : payout)
      reward += get_portion_of_reward(entry.portions, total_master_node_reward);
    return reward;
  }

  enum struct reward_type
  {
    miner,
    mnode,
    governance
  };

  struct reward_payout
  {
    reward_type            type;
    account_public_address address;
    uint64_t               amount;
    bool operator==(master_nodes::payout_entry const &other) const { return address == other.address; }
  };

  bool construct_miner_tx(
      size_t height,
      size_t median_weight,
      uint64_t already_generated_coins,
      size_t current_block_weight,
      uint64_t fee,
      transaction& tx,
      const beldex_miner_tx_context &miner_tx_context,
      const blobdata& extra_nonce,
      hf hard_fork_version,
      const crypto::signature security_signature)
  {
    tx.vin.clear();
    tx.vout.clear();
    tx.extra.clear();
    tx.output_unlock_times.clear();
    tx.type    = txtype::standard;
    tx.version = transaction::get_max_version_for_hf(hard_fork_version);

    keypair const txkey{hw::get_device("default")};
    keypair const gov_key = get_deterministic_keypair_from_height(height); // NOTE: Always need since we use same key for master node

    // NOTE: TX Extra
    
      add_tx_extra<tx_extra_pub_key>(tx, txkey.pub);
      if(!extra_nonce.empty())
      {
        if(!add_extra_nonce_to_tx_extra(tx.extra, extra_nonce))
          return false;
      }

      // TODO(doyle): We don't need to do this. It's a deterministic key.
      if (already_generated_coins != 0)
        add_tx_extra<tx_extra_pub_key>(tx, gov_key.pub);

      add_master_node_winner_to_tx_extra(tx.extra, miner_tx_context.block_leader.key);
    

      beldex_block_reward_context block_reward_context = {};
      block_reward_context.fee                       = fee;
      block_reward_context.height                    = height;
      block_reward_context.block_leader_payouts      = miner_tx_context.block_leader.payouts;
      block_reward_context.batched_governance        = miner_tx_context.batched_governance;
      block_reward_context.registration_governance_fee = miner_tx_context.registration_governance_fee;

    block_reward_parts reward_parts{};
    if(!get_beldex_block_reward(median_weight, current_block_weight, already_generated_coins, hard_fork_version, reward_parts, block_reward_context))
    {
      LOG_PRINT_L0("Failed to calculate block reward");
      return false;
    }
    // TODO(doyle): Batching awards
    //
    // NOTE: Summarise rewards to payout (up to 9 payout entries/outputs)
    //
    // Miner Block
    // - 1       | Miner
    // - Up To 4 | Block Leader (Queued node at the top of the Master Node List)
    // - Up To 1 | Governance
    //
    // POS Block
    // - Up to 4 | Block Producer (0-3 for Pooled Master Node)
    // - Up To 4 | Block Leader   (Queued node at the top of the Master Node List)
    // - Up To 1 | Governance     (When a block is at the Governance payout interval)
    //
    // NOTE: POS Block Payment Details
    //
    // By default, when POS round is 0, the Block Producer is the Block
    // Leader. Coinbase and transaction fees are given to the Block Leader.
    // This is the common case, and in that instance we avoid generating
    // duplicate outputs and payment occurs in 1 output.
    //
    // On alternative rounds, transaction fees are given to the alternative
    // block producer (which is now different from the Block Leader). The
    // original block producer still receives the coinbase reward. A POS
    // round's failure is determined by the non-participation of the members of
    // the quorum, so failing a round's onus is not always on the original block
    // producer (it could be the validators colluding) hence why they still
    // receive the coinbase.
    //
    // Allocating the transaction fee to alternative block producers on
    // alternative rounds dis-incentivizes members in the quorum from
    // intentionally not participating in the quorum to try and attain a spot as
    // the subsequent alternative leader and snag a reward. The reward they
    // receive instead is just the transaction fee.
    //
    // Purposely not participating to exploit alternative round transaction fees
    // is further dis-incentivized as it is recorded on their behaviour metrics
    // (multiple non-participation marks over the monitoring period will induce
    // a decommission) by members of the quorum.

    size_t rewards_length                = 0;
    std::array<reward_payout, 9> rewards = {};

    if (hard_fork_version >= hf::hf9_master_nodes)
      CHECK_AND_ASSERT_MES(miner_tx_context.block_leader.payouts.size(), false, "Constructing a block leader reward for block but no payout entries specified");

    // NOTE: Add Block Producer Reward
    master_nodes::payout const &leader = miner_tx_context.block_leader;
    if (miner_tx_context.POS)
    {
      CHECK_AND_ASSERT_MES(miner_tx_context.POS_block_producer.payouts.size(), false, "Constructing a reward for block produced by POS but no payout entries specified");
      CHECK_AND_ASSERT_MES(miner_tx_context.POS_block_producer.key, false, "Null Key given for POS Block Producer");
      CHECK_AND_ASSERT_MES(hard_fork_version >= hf::hf17_POS , false, "POS Block Producer is not valid until HF16, current HF" << static_cast<int>(hard_fork_version));

      uint64_t leader_reward = reward_parts.master_node_total;
      if (miner_tx_context.block_leader.key == miner_tx_context.POS_block_producer.key)
      {
        leader_reward += reward_parts.miner_fee;
      }
      else if (reward_parts.miner_fee)
      {
        // Alternative Block Producer (receives just miner fee, if there is one)
        master_nodes::payout const &producer = miner_tx_context.POS_block_producer;
        std::vector<uint64_t> split_rewards   = distribute_reward_by_portions(producer.payouts, reward_parts.miner_fee, true /*distribute_remainder*/);

        for (size_t i = 0; i < producer.payouts.size(); i++)
          rewards[rewards_length++] = {reward_type::mnode, producer.payouts[i].address, split_rewards[i]};
      }

      std::vector<uint64_t> split_rewards = distribute_reward_by_portions(leader.payouts, leader_reward, true /*distribute_remainder*/);
      for (size_t i = 0; i < leader.payouts.size(); i++)
        rewards[rewards_length++] = {reward_type::mnode, leader.payouts[i].address, split_rewards[i]};
    }
    else
    {

      CHECK_AND_ASSERT_MES(miner_tx_context.POS_block_producer.payouts.empty(), false, "Constructing a reward for block produced by miner but payout entries specified");

      if (uint64_t miner_amount = reward_parts.base_miner + reward_parts.miner_fee; miner_amount)
        rewards[rewards_length++] = {reward_type::miner, miner_tx_context.miner_block_producer, miner_amount};

      if (hard_fork_version >= hf::hf9_master_nodes)
      {
        std::vector<uint64_t> split_rewards =
            distribute_reward_by_portions(leader.payouts,
                                          reward_parts.master_node_total,
                                          hard_fork_version >= hf::hf17_POS /*distribute_remainder*/);
        for (size_t i = 0; i < leader.payouts.size(); i++)
          rewards[rewards_length++] = {reward_type::mnode, leader.payouts[i].address, split_rewards[i]};
      }
    }

    // NOTE: Add Governance Payout
    if (hard_fork_version >= hf::hf17_POS && already_generated_coins != 0)
    {
      if (reward_parts.governance_paid == 0)
      {
        CHECK_AND_ASSERT_MES(hard_fork_version >= hf::hf17_POS, false, "Governance reward can NOT be 0 after hardfork 17, hard_fork_version: " << static_cast<int>(hard_fork_version));
      }
      else
      {
        const network_type nettype = miner_tx_context.nettype;
        cryptonote::address_parse_info governance_wallet_address;
        cryptonote::get_account_address_from_str(governance_wallet_address, nettype, cryptonote::get_config(nettype).governance_wallet_address(hard_fork_version));
        rewards[rewards_length++] = {reward_type::governance, governance_wallet_address.address, reward_parts.governance_paid};
      }
    }
    CHECK_AND_ASSERT_MES(rewards_length <= rewards.size(), false, "More rewards specified than supported, number of rewards: " << rewards_length << ", capacity: " << rewards.size());
    CHECK_AND_ASSERT_MES(rewards_length > 0,               false, "Zero rewards are to be payed out, there should be atleast 1");

    // NOTE: Make TX Outputs
    uint64_t summary_amounts = 0;
    for (size_t reward_index = 0; reward_index < rewards_length; reward_index++)
    {
      auto const &[type, address, amount] = rewards[reward_index];
      assert(amount > 0);

      crypto::public_key out_eph_public_key{};

      // TODO(doyle): I don't think txkey is necessary, just use the governance key?
      keypair const &derivation_pair = (type == reward_type::miner) ? txkey : gov_key;
      crypto::key_derivation derivation{};

      if (!get_deterministic_output_key(address, derivation_pair, reward_index, out_eph_public_key))
      {
        MERROR("Failed to generate output one-time public key");
        return false;
      }


      txout_to_key tk = {};
      tk.key          = out_eph_public_key;

      tx_out out = {};
      out.target = tk;
      out.amount = amount;
      tx.vout.push_back(out);
      tx.output_unlock_times.push_back(height + MINED_MONEY_UNLOCK_WINDOW);
      summary_amounts += amount;
    }

    uint64_t expected_amount = 0;
    if (hard_fork_version <= hf::hf16)
    {
      // NOTE: Use the amount actually paid out when we split the master node
      // reward (across up to 4 recipients) which may actually pay out less than
      // the total reward allocated for Master Nodes (due to remainder from
      // division). This occurred prior to HF15, after that we redistribute dust
      // properly.
      expected_amount = reward_parts.base_miner + reward_parts.miner_fee + reward_parts.governance_paid;
      for (size_t reward_index = 0; reward_index < rewards_length; reward_index++)
      {
        [[maybe_unused]] auto const &[type, address, amount] = rewards[reward_index];
        if (type == reward_type::mnode) expected_amount += amount;
      }
    }
    else
    {
      expected_amount = reward_parts.base_miner + reward_parts.miner_fee + reward_parts.governance_paid + reward_parts.master_node_total;
    }

    CHECK_AND_ASSERT_MES(summary_amounts == expected_amount, false, "Failed to construct miner tx, summary_amounts = " << summary_amounts << " not equal total block_reward = " << expected_amount);
    CHECK_AND_ASSERT_MES(tx.vout.size() == rewards_length, false, "TX output mis-match with rewards expected: " << rewards_length << ", tx outputs: " << tx.vout.size());

    //lock
    tx.unlock_time = height + MINED_MONEY_UNLOCK_WINDOW;
    tx.vin.push_back(txin_gen{height});
    tx.invalidate_hashes();

    //LOG_PRINT("MINER_TX generated ok, block_reward=" << print_money(block_reward) << "("  << print_money(block_reward - fee) << "+" << print_money(fee)
    //  << "), current_block_size=" << current_block_size << ", already_generated_coins=" << already_generated_coins << ", tx_id=" << get_transaction_hash(tx), LOG_LEVEL_2);

    if ((hard_fork_version >= hf::hf12_security_signature) && !miner_tx_context.POS) {
      add_security_signature_to_tx_extra(tx.extra, security_signature);
    }
    LOG_PRINT_L2("MINER_TX generated ok");
    return true;
  }

  bool get_beldex_block_reward(size_t median_weight, size_t current_block_weight, uint64_t already_generated_coins, hf hard_fork_version, block_reward_parts &result, const beldex_block_reward_context &beldex_context)
  {
    result = {};
    uint64_t base_reward, base_reward_unpenalized;
    if (!get_base_block_reward(median_weight, current_block_weight, already_generated_coins, base_reward, base_reward_unpenalized, hard_fork_version, beldex_context.height))
    {
      MERROR("Failed to calculate base block reward");
      return false;
    }

    if (base_reward == 0)
    {
      MERROR("Unexpected base reward of 0");
      return false;
    }

    if (already_generated_coins == 0)
    {
      result.original_base_reward = result.base_miner = base_reward;
      return true;
    }

    // We base governance fees and MN rewards based on the block reward formula.  (Prior to HF13,
    // however, they were accidentally based on the block reward formula *after* subtracting a
    // potential penalty if the block producer includes txes beyond the median size limit).
    //result.original_base_reward = hard_fork_version >= hf::hf15_flash ? base_reward_unpenalized : base_reward;
    result.original_base_reward = base_reward;

    // There is a goverance fee due every block.  Beginning in hardfork 10 this is still subtracted
    // from the block reward as if it was paid, but the actual payments get batched into rare, large
    // accumulated payments.  (Before hardfork 10 they are included in every block, unbatched).
    result.governance_due  = governance_reward_formula(result.original_base_reward, hard_fork_version);
    result.governance_paid = hard_fork_version >= hf::hf10_bulletproofs
        ? beldex_context.batched_governance
        : result.governance_due;

    const uint64_t registration_governance_fee =
        hard_fork_version >= feature::PRIVACY_TOKENS ? beldex_context.registration_governance_fee : 0;
    result.governance_paid += registration_governance_fee;

    uint64_t const master_node_reward = master_node_reward_formula(result.original_base_reward, hard_fork_version);
    if (hard_fork_version < hf::hf17_POS)
    {
      result.master_node_total = calculate_sum_of_portions(beldex_context.block_leader_payouts, master_node_reward);
      // The base_miner amount is everything left in the base reward after subtracting off the master
      // node and governance fee amounts (the due amount in the latter case). (Any penalty for
      // exceeding the block limit is already removed from base_reward).
      uint64_t non_miner_amounts = result.governance_due + result.master_node_total;
      result.base_miner = base_reward > non_miner_amounts ? base_reward - non_miner_amounts : 0;
      result.miner_fee = beldex_context.fee;
    }
    else
    {
      result.master_node_total = master_node_reward;

      if (beldex_context.testnet_override)
      {
        result.miner_fee = beldex_context.fee;
      }
      else
      {
        uint64_t const penalty = base_reward_unpenalized - base_reward;
        result.miner_fee = penalty >= beldex_context.fee ? 0 : beldex_context.fee - penalty;
      }
      if (registration_governance_fee > result.miner_fee)
      {
        MERROR("registration_governance_fee (" << registration_governance_fee
            << ") exceeds available miner fee (" << result.miner_fee << ") after penalty");
        return false;
      }
      result.miner_fee -= registration_governance_fee;

      // In HF16, the block producer changes between the Miner and Master Node
      // depending on the state of the Master Node network. The producer is no
      // longer allocated a block reward (unless they are a Master Node) but
      // always receive the transaction fees. Any penalty for exceeding the
      // block limit must now be paid from the common reward received by all
      // Block Producer's (i.e. their transaction fees for constructing the
      // block).
      uint64_t allocated = result.governance_due + result.master_node_total;
      uint64_t remainder = base_reward_unpenalized - allocated;
      if (allocated > base_reward_unpenalized || remainder != 0)
      {
        if (allocated > base_reward_unpenalized)
          MERROR("We allocated more reward " << cryptonote::print_money(allocated) << " than what was available " << cryptonote::print_money(base_reward_unpenalized));
        else
          MERROR("We allocated reward but there was still " << cryptonote::print_money(remainder) << " beldex left to distribute.");
        return false;
      }
    }

    return true;
  }

  crypto::public_key get_destination_view_key_pub(const std::vector<tx_destination_entry> &destinations, const std::optional<cryptonote::tx_destination_entry>& change_addr)
  {
    account_public_address addr = {null_pkey, null_pkey};
    size_t count = 0;
    for (const auto &i : destinations)
    {
      if (i.amount == 0)
        continue;
      if (change_addr && change_addr->addr == i.addr)
      {
        continue;
      }
      if (i.addr == addr)
        continue;
      if (count > 0)
        return null_pkey;
      addr = i.addr;
      ++count;
    }
    if (count == 0 && change_addr)
      return change_addr->addr.m_view_public_key;
    return addr.m_view_public_key;
  }
  //---------------------------------------------------------------
  bool construct_tx_with_tx_key(const account_keys& sender_account_keys, const std::unordered_map<crypto::public_key, subaddress_index>& subaddresses, std::vector<tx_source_entry>& sources, std::vector<tx_destination_entry>& destinations, const std::optional<tx_destination_entry>& change_addr, const std::vector<uint8_t> &extra, transaction& tx, uint64_t unlock_time, const crypto::secret_key &tx_key, const std::vector<crypto::secret_key> &additional_tx_keys, const rct::RCTConfig &rct_config, rct::multisig_out *msout, bool shuffle_outs, beldex_construct_tx_params const &tx_params)
  {
    hw::device &hwdev = sender_account_keys.get_device();

    if (sources.empty())
    {
      LOG_ERROR("Empty sources");
      return false;
    }

    // HF22: multiple distinct privacy tokens (plus native BDX) are allowed
    // in one tx. The zy_balance_proof stays sound because the residual commitment
    // P = sum_in_C - sum_out_C expands to
    //   Σ_token token_id_a*(Σin_a - Σout_a)  +  secret_x*X  +  mask_delta*G,
    // and the per-token token_id terms vanish only if EACH token independently
    // conserves (token_id_a, X, G are linearly independent hash-derived points,
    // so the linear-composition proof that P lies in span(G, X) can't verify
    // otherwise). The surjection (per-output BGE) and outputs range proof
    // already tag each output by its OWN blinded_token_id, and verTokenProofs
    // explicitly permits mixed token ids -- so no single-token restriction is
    // needed here.
    //
    // Sanity check only: every privacy-token destination must be backed by a
    // spent source of the SAME token (mints add their outputs via deploy/mint,
    // which take a different path and carry no zy sources here). Without a
    // matching source the per-output surjection would fail downstream anyway;
    // catching it here gives a clearer error.
    if (tx_params.tx_type != txtype::register_privacy_token && tx_params.tx_type != txtype::mint_token)
    {
      std::set<crypto::token_id> source_token_ids;
      for (const auto& s : sources)
        if (s.is_zyphora())
          source_token_ids.insert(s.token_id);
      for (const auto& d : destinations)
      {
        if (!d.is_zyphora())
          continue;
        if (source_token_ids.find(d.token_id) == source_token_ids.end())
        {
          LOG_ERROR("Cannot construct tx: destination targets privacy token "
                    << d.token_id << " but no spent source provides it");
          return false;
        }
      }
    }

    std::vector<rct::key> amount_keys;
    tx.set_null();
    amount_keys.clear();
    if (msout)
    {
      msout->c.clear();
    }

    tx.version = transaction::get_max_version_for_hf(tx_params.hf_version);
    /*CHECK_AND_ASSERT_MES(tx.version >= txversion::v4_tx_types, false, "Cannot construct pre-v4 transactions");
    CHECK_AND_ASSERT_MES(rct_config.range_proof_type == rct::RangeProofType::PaddedBulletproof &&
            (rct_config.bp_version == 0 || rct_config.bp_version >= 3),
            false, "Cannot construct pre-CLSAG transactions");*/

    tx.type = tx_params.tx_type;
    if (tx.version <= txversion::v2_ringct)
        tx.unlock_time = unlock_time;

    if (tx_params.burn_percent)
    {
      LOG_ERROR("cannot construct tx: internal error: burn percent must be converted to fixed burn amount in the wallet");
      return false;
    }

    tx.extra = extra;
    crypto::public_key txkey_pub;

    if (tx.type == txtype::stake) {
      crypto::secret_key tx_sk{tx_key};
      bool added = hwdev.update_staking_tx_secret_key(tx_sk);
      CHECK_AND_NO_ASSERT_MES(added, false, "Failed to add tx secret key to stake transaction");

      cryptonote::add_tx_secret_key_to_tx_extra(tx.extra, tx_sk);
    }

    // if we have a stealth payment id, find it and encrypt it with the tx key now
    std::vector<tx_extra_field> tx_extra_fields;
    if (parse_tx_extra(tx.extra, tx_extra_fields))
    {
      bool add_dummy_payment_id = true;

      tx_extra_nonce extra_nonce;
      if (find_tx_extra_field_by_type(tx_extra_fields, extra_nonce))
      {
        crypto::hash payment_id = null_hash;
        crypto::hash8 payment_id8 = null_hash8;
        if (get_encrypted_payment_id_from_tx_extra_nonce(extra_nonce.nonce, payment_id8))
        {
          LOG_PRINT_L2("Encrypting payment id " << payment_id8);
          crypto::public_key view_key_pub = get_destination_view_key_pub(destinations, change_addr);
          if (view_key_pub == null_pkey)
          {
            LOG_ERROR("Destinations have to have exactly one output to support encrypted payment ids");
            return false;
          }

          if (!hwdev.encrypt_payment_id(payment_id8, view_key_pub, tx_key))
          {
            LOG_ERROR("Failed to encrypt payment id");
            return false;
          }

          std::string extra_nonce;
          set_encrypted_payment_id_to_tx_extra_nonce(extra_nonce, payment_id8);
          remove_field_from_tx_extra<tx_extra_nonce>(tx.extra);
          if (!add_extra_nonce_to_tx_extra(tx.extra, extra_nonce))
          {
            LOG_ERROR("Failed to add encrypted payment id to tx extra");
            return false;
          }
          LOG_PRINT_L1("Encrypted payment ID: " << payment_id8);
          add_dummy_payment_id = false;
        }
        else if (get_payment_id_from_tx_extra_nonce(extra_nonce.nonce, payment_id))
        {
          add_dummy_payment_id = false;
        }
      }

      // we don't add one if we've got more than the usual 1 destination plus change
      if (destinations.size() > 2)
        add_dummy_payment_id = false;

      if (add_dummy_payment_id)
      {
        // if we have neither long nor short payment id, add a dummy short one,
        // this should end up being the vast majority of txes as time goes on
        std::string extra_nonce;
        crypto::hash8 payment_id8 = null_hash8;
        crypto::public_key view_key_pub = get_destination_view_key_pub(destinations, change_addr);
        if (view_key_pub == null_pkey)
        {
          LOG_ERROR("Failed to get key to encrypt dummy payment id with");
        }
        else
        {
          hwdev.encrypt_payment_id(payment_id8, view_key_pub, tx_key);
          set_encrypted_payment_id_to_tx_extra_nonce(extra_nonce, payment_id8);
          if (!add_extra_nonce_to_tx_extra(tx.extra, extra_nonce))
          {
            LOG_ERROR("Failed to add dummy encrypted payment id to tx extra");
            // continue anyway
          }
        }
      }
    }
    else
    {
      MWARNING("Failed to parse tx extra");
      tx_extra_fields.clear();
    }

    struct input_generation_context_data
    {
      keypair in_ephemeral;
    };
    std::vector<input_generation_context_data> in_contexts;

    // HF22: data needed to generate each zyphora input's ZY_sig, deferred
    // until the tx prefix hash is known (the ring signature message). Sized
    // and indexed in parallel with sources/tx.vin/in_contexts so it survives
    // the input-sorting permutation below unchanged.
    struct zy_sig_pending_data
    {
      rct::keyV ring_P, ring_A, ring_T; // stealth addrs, amount commitments, blinded token ids
      // Secret fields are scrubbed_key so they are wiped when this entry is
      // destroyed, on every exit path of construct_tx.
      rct::scrubbed_key spend_secret;     // p
      rct::scrubbed_key amount_mask_diff; // f
      rct::scrubbed_key token_mask_diff;  // t
      rct::key pseudo_out_amount_commitment;
      rct::key pseudo_out_blinded_token_id;
      rct::scrubbed_key pseudo_token_r;    // mask used to build pseudo_out_blinded_token_id (for surjection-proof ring matching)
      rct::scrubbed_key pseudo_amount_mask; // mask used in pseudo_out_amount_commitment (for balance-proof Δmask)
      rct::scrubbed_key real_r;            // real spent output's own token-id blinding scalar (for balance-proof X-term)
      unsigned int real_index;
    };
    std::vector<std::optional<zy_sig_pending_data>> zy_pending(sources.size());

    uint64_t summary_inputs_money = 0;
    //fill inputs
    int idx = -1;
    for(const tx_source_entry& src_entr:  sources)
    {
      ++idx;
      if(src_entr.real_output >= src_entr.outputs.size())
      {
        LOG_ERROR("real_output index (" << src_entr.real_output << ")bigger than output_keys.size()=" << src_entr.outputs.size());
        return false;
      }
      // Zyphora input amounts are token-denominated, not BDX -- they must
      // not be mixed into the native money balance check below.
      if (!src_entr.is_zyphora())
        summary_inputs_money += src_entr.amount;

      //key_derivation recv_derivation;
      in_contexts.push_back(input_generation_context_data());
      keypair& in_ephemeral = in_contexts.back().in_ephemeral;
      crypto::key_image img;
      const auto& out_key = reinterpret_cast<const crypto::public_key&>(src_entr.outputs[src_entr.real_output].second.dest);
      if(!generate_key_image_helper(sender_account_keys, subaddresses, out_key, src_entr.real_out_tx_key, src_entr.real_out_additional_tx_keys, src_entr.real_output_in_tx_index, in_ephemeral,img, hwdev))
      {
        LOG_ERROR("Key image generation failed!");
        return false;
      }

      //check that derivated key is equal with real output key (if non multisig)
      if(!msout && !(in_ephemeral.pub == src_entr.outputs[src_entr.real_output].second.dest) )
      {
        LOG_ERROR("derived public key mismatch with output public key at index " << idx << ", real out " << src_entr.real_output << "!\nderived_key:"
          << tools::type_to_hex(in_ephemeral.pub) << "\nreal output_public_key:"
          << tools::type_to_hex(src_entr.outputs[src_entr.real_output].second.dest) );
        LOG_ERROR("amount " << src_entr.amount << ", rct " << src_entr.rct);
        LOG_ERROR("tx pubkey " << src_entr.real_out_tx_key << ", real_output_in_tx_index " << src_entr.real_output_in_tx_index);
        return false;
      }

      if (src_entr.is_zyphora())
      {
        // This output's token-id blinding secret r (T = token_id + r*X) was
        // already derived once at receive/scan time (decode_zyphora_output,
        // using the same zyphora_derivation_to_scalar(derivation, output_index,
        // "token_blind") computation) and cached in transfer_details::m_token_mask,
        // carried here via tx_source_entry::token_mask. Reuse it instead of
        // re-deriving, mirroring Zano's cache-at-scan-time design.
        rct::scrubbed_key real_r = src_entr.token_mask;

        const rct::key token_id_pt = rct::tid2rct(src_entr.token_id);
        // T_real = token_id + real_r*X -- the EXACT blinded token id already
        // public on the real spent output. The pseudo-output's amount
        // commitment must be built on this same T_real (not a fresh blinding),
        // so that for the real ring index, A[real] - pseudo_A collapses to a
        // pure G-multiple (mask_diff*G) with no leftover X-component scaled
        // by the secret amount. Mirrors Zano's currency_format_utils.cpp:2490
        // (pseudo_out_amount_commitment = se.amount*source_blinded_token_id + ...).
        // pseudo_T below is built as an offset from T_real (not raw token_id),
        // matching Zano's T^p_i = T_i + r'_i*X (currency_format_utils.cpp:2484):
        // pseudo_T = T_real + pseudo_token_r*X = token_id + (real_r+pseudo_token_r)*X.
        // That makes the layer-2/X ring-opening secret just -pseudo_token_r,
        // since T_real - pseudo_T = -pseudo_token_r*X (real_r cancels).
        rct::key T_real = rct::blindTokenId(token_id_pt, real_r);
        rct::scrubbed_key pseudo_amount_mask, pseudo_token_r;
        rct::skGen(pseudo_amount_mask);
        rct::skGen(pseudo_token_r);
        rct::key pseudo_A = rct::commitToken(pseudo_amount_mask, T_real, src_entr.amount);
        rct::key pseudo_T = rct::blindTokenId(T_real, pseudo_token_r);

        rct::scrubbed_key f, t;
        sc_sub(f.bytes, src_entr.mask.bytes, pseudo_amount_mask.bytes);
        sc_sub(t.bytes, rct::zero().bytes, pseudo_token_r.bytes);

        zy_sig_pending_data pending{};
        pending.ring_P.reserve(src_entr.outputs.size());
        pending.ring_A.reserve(src_entr.outputs.size());
        pending.ring_T.reserve(src_entr.ring_blinded_token_ids.size());
        for (const auto& oe : src_entr.outputs)
        {
          pending.ring_P.push_back(oe.second.dest);
          pending.ring_A.push_back(oe.second.mask);
        }
        for (const auto& tid : src_entr.ring_blinded_token_ids)
          pending.ring_T.push_back(rct::tid2rct(tid));
        pending.spend_secret     = rct::sk2rct(in_ephemeral.sec);
        pending.amount_mask_diff = f;
        pending.token_mask_diff  = t;
        pending.pseudo_out_amount_commitment = pseudo_A;
        pending.pseudo_out_blinded_token_id  = pseudo_T;
        pending.pseudo_token_r     = pseudo_token_r;
        pending.pseudo_amount_mask = pseudo_amount_mask;
        pending.real_r      = real_r;
        pending.real_index = static_cast<unsigned int>(src_entr.real_output);
        zy_pending[idx] = std::move(pending);

        txin_zy_input input_zy;
        input_zy.k_image = msout ? rct::rct2ki(src_entr.multisig_kLRki.ki) : img;
        
        for (const tx_source_entry::output_entry& out_entry : src_entr.outputs)
          input_zy.key_offsets.push_back(out_entry.first);
        input_zy.key_offsets = absolute_output_offsets_to_relative(input_zy.key_offsets);
        tx.vin.push_back(input_zy);
        continue;
      }

      //put key image into tx input
      txin_to_key input_to_key;
      input_to_key.amount = src_entr.amount;
      input_to_key.k_image = msout ? rct::rct2ki(src_entr.multisig_kLRki.ki) : img;

      //fill outputs array and use relative offsets
      for(const tx_source_entry::output_entry& out_entry: src_entr.outputs)
        input_to_key.key_offsets.push_back(out_entry.first);

      input_to_key.key_offsets = absolute_output_offsets_to_relative(input_to_key.key_offsets);
      tx.vin.push_back(input_to_key);
    }

    if (shuffle_outs)
    {
      std::shuffle(destinations.begin(), destinations.end(), crypto::random_device{});
    }

    // sort ins by their key image
    auto vin_key_image = [](const txin_v& in) -> const crypto::key_image& {
      if (const auto* zy = std::get_if<txin_zy_input>(&in))
        return zy->k_image;
      return var::get<txin_to_key>(in).k_image;
    };
    std::vector<size_t> ins_order(sources.size());
    for (size_t n = 0; n < sources.size(); ++n)
      ins_order[n] = n;
    std::sort(ins_order.begin(), ins_order.end(), [&](const size_t i0, const size_t i1) {
      const crypto::key_image &ki0 = vin_key_image(tx.vin[i0]);
      const crypto::key_image &ki1 = vin_key_image(tx.vin[i1]);
      return memcmp(&ki0, &ki1, sizeof(ki0)) > 0;
    });
    tools::apply_permutation(ins_order, [&] (size_t i0, size_t i1) {
      std::swap(tx.vin[i0], tx.vin[i1]);
      std::swap(in_contexts[i0], in_contexts[i1]);
      std::swap(sources[i0], sources[i1]);
      std::swap(zy_pending[i0], zy_pending[i1]);
    });

    // figure out if we need to make additional tx pubkeys
    size_t num_stdaddresses = 0;
    size_t num_subaddresses = 0;
    account_public_address single_dest_subaddress;
    classify_addresses(destinations, change_addr, num_stdaddresses, num_subaddresses, single_dest_subaddress);

    // Privacy-token content forces the plain R=tx_key*G form.
    const bool has_zyphora_content = tx_has_zyphora_content(tx_params, sources, destinations);

    // if this is a single-destination transfer to a subaddress, we set the tx pubkey to R=s*D
    if (num_stdaddresses == 0 && num_subaddresses == 1 && !has_zyphora_content)
    {
      txkey_pub = rct::rct2pk(hwdev.scalarmultKey(rct::pk2rct(single_dest_subaddress.m_spend_public_key), rct::sk2rct(tx_key)));
    }
    else
    {
      txkey_pub = rct::rct2pk(hwdev.scalarmultBase(rct::sk2rct(tx_key)));
    }
    remove_field_from_tx_extra<tx_extra_pub_key>(tx.extra);
    add_tx_extra<tx_extra_pub_key>(tx, txkey_pub);

    std::vector<crypto::public_key> additional_tx_public_keys;

    bool need_additional_txkeys = need_additional_tx_keys(num_stdaddresses, num_subaddresses, has_zyphora_content);
    if (need_additional_txkeys)
      CHECK_AND_ASSERT_MES(destinations.size() == additional_tx_keys.size(), false, "Wrong amount of additional tx keys");

    uint64_t summary_outs_money = 0;
    //fill outputs
    size_t output_index = 0;

    // HF22: per-output blinding data for zyphora outputs, needed later to
    // generate each output's token surjection proof (BGE). Indexed in parallel
    // with destinations/tx.vout (1:1, in order -- no extra outputs are added
    // after this loop).
    struct zy_out_pending_data
    {
      rct::key token_id_rct;       // plaintext token id point (known to sender only)
      rct::scrubbed_key blind_r;   // s_j such that T = token_id_rct + blind_r*X
      rct::key T;                  // blinded_token_id of this output
      rct::scrubbed_key amount_mask; // mask used in this output's amount commitment (for balance proof)
      rct::key amount_commitment;  // C = amount*T + amount_mask*G
    };
    std::vector<std::optional<zy_out_pending_data>> zy_out_pending(destinations.size());

    tx_extra_tx_key_image_proofs key_image_proofs;
    bool found_change_already = false;
    for(const tx_destination_entry& dst_entr: destinations)
    {
      if (dst_entr.is_zyphora() && tx_params.hf_version < feature::PRIVACY_TOKENS)
      {
        LOG_ERROR("Cannot construct privacy-token output before the privacy-token hard fork");
        return false;
      }

      crypto::public_key out_eph_public_key;

      bool this_dst_is_change_addr = false;
      hwdev.generate_output_ephemeral_keys(static_cast<uint16_t>(tx.version), this_dst_is_change_addr, sender_account_keys, txkey_pub, tx_key,
                                           dst_entr, change_addr, output_index,
                                           need_additional_txkeys, additional_tx_keys,
                                           additional_tx_public_keys, amount_keys, out_eph_public_key);

      if (tx.version >= txversion::v3_per_output_unlock_times)
      {
        if (change_addr && *change_addr == dst_entr && this_dst_is_change_addr && !found_change_already)
        {
          found_change_already = true;
          tx.output_unlock_times.push_back(0); // 0 unlock time for change
        }
        else
        {
          tx.output_unlock_times.push_back(dst_entr.unlock_time ? dst_entr.unlock_time : unlock_time);
        }
      }

      if (tx.type == txtype::stake)
      {
        CHECK_AND_ASSERT_MES(dst_entr.addr == sender_account_keys.m_account_address, false, "A staking contribution must return back to the original sendee otherwise the pre-calculated key image is incorrect");
        CHECK_AND_ASSERT_MES(dst_entr.is_subaddress == false, false, "Staking back to a subaddress is not allowed"); // TODO(beldex): Maybe one day, revisit this
        CHECK_AND_ASSERT_MES(need_additional_txkeys == false, false, "Staking TX's can not required additional TX Keys"); // TODO(beldex): Maybe one day, revisit this

        if (!(change_addr && *change_addr == dst_entr))
        {
          auto& proof = key_image_proofs.proofs.emplace_back();
          keypair ephemeral_keys{};
          if(!generate_key_image_helper(sender_account_keys, subaddresses, out_eph_public_key, txkey_pub, additional_tx_public_keys, output_index, ephemeral_keys, proof.key_image, hwdev))
          {
            LOG_ERROR("Key image generation failed for staking TX!");
            return false;
          }

          hwdev.generate_key_image_signature(proof.key_image, out_eph_public_key, ephemeral_keys.sec, proof.signature);
        }
      }

      tx_out out;
      if (dst_entr.is_zyphora())
      {
        MTRACE("Constructing privacy token output");
        // ── HF22: privacy token output ──────────────────────────────────
        // stealth_address is already out_eph_public_key (derived above)
        tx_out_zyphora zout;
        zout.stealth_address = out_eph_public_key;

        // Derive blinding scalars for this output index
        crypto::key_derivation derivation{};
        bool use_additional = need_additional_txkeys && dst_entr.is_subaddress;
        const crypto::secret_key& derivation_tx_key = use_additional ? additional_tx_keys[output_index] : tx_key;
        hwdev.generate_key_derivation(dst_entr.addr.m_view_public_key, derivation_tx_key, derivation);
        MTRACE("Key derivation for output done");

        // Blinded token ID:  T = token_id + r*X
        rct::scrubbed_key r = zyphora_derivation_to_scalar(derivation, output_index, "token_blind");
        rct::key rX = rct::scalarmultX(r);
        const rct::key& token_id_rct = rct::tid2rct(dst_entr.token_id);
        rct::key T;
        rct::addKeys(T, token_id_rct, rX);
        zout.blinded_token_id = rct::rct2tid(T);
        MTRACE("Blinded token ID done");

        // Amount commitment:  C = amount * T + mask * G
        // Uses this output's OWN blinded token id T (not the plaintext
        // token_id) as the base -- see rct::commitToken for why: pseudo-output
        // construction on the spending side reconstructs this exact T from
        // the recovered blinding scalar, so the CLSAG_GGX layer-1 (mask)
        // relation cancels cleanly. Mirrors Zano's
        // currency_format_utils.cpp:2456 (source_amount_commitment formula).
        rct::scrubbed_key mask = zyphora_derivation_to_scalar(derivation, output_index, "amount_mask");
        rct::key amount_commitment = rct::commitToken(mask, T, dst_entr.amount);
        zout.amount_commitment = rct::rct2pk(amount_commitment);
        MTRACE("Amount commitment done");

        // Encrypted amount
        rct::scrubbed_key enc_key = zyphora_derivation_to_scalar(derivation, output_index, "enc_amount");
        uint64_t enc_mask_64;
        memcpy(&enc_mask_64, enc_key.bytes, sizeof(uint64_t));
        zout.encrypted_amount = dst_entr.amount ^ enc_mask_64;
        MTRACE("Encrypted amount done");

        zout.version  = 0;
        zout.mix_attr = 0;

        out.amount = 0;   // plaintext amount is always 0 for ZY outputs
        out.target = zout;

        // Stash this output's token-id blinding data for surjection-proof
        // (BGE) generation once the tx prefix hash is known, below.
        zy_out_pending_data out_pending{};
        out_pending.token_id_rct      = token_id_rct;
        out_pending.blind_r           = r;
        out_pending.T                 = T;
        out_pending.amount_mask       = mask;
        out_pending.amount_commitment = amount_commitment;
        zy_out_pending[output_index] = std::move(out_pending);
      }
      else
      {
        // ── Standard BDX output ───────────────────────────────────────────────
        txout_to_key tk;
        tk.key = out_eph_public_key;
        out.amount = dst_entr.amount;
        out.target = tk;
      }

      tx.vout.push_back(out);
      output_index++;

      // In mint transaction, we are creating new coins, so we don't need to add the amount to the summary_outs_money
      // In deploy transaction, we are creating a new token, so we don't need to add the amount to the summary_outs_money
      // Zyphora destination amounts are token-denominated, not BDX, and must not be mixed into the native money balance check.
      if(tx.type != txtype::register_privacy_token && tx.type != txtype::mint_token && !dst_entr.is_zyphora())
        summary_outs_money += dst_entr.amount;
    }
    CHECK_AND_ASSERT_MES(additional_tx_public_keys.size() == additional_tx_keys.size(), false, "Internal error creating additional public keys");

    if (tx.type == txtype::stake)
    {
      CHECK_AND_ASSERT_MES(key_image_proofs.proofs.size() >= 1, false, "No key image proofs were generated for staking tx");
      add_tx_key_image_proofs_to_tx_extra(tx.extra, key_image_proofs);

      if (tx_params.hf_version <= hf::hf15_flash)
        tx.type = txtype::standard;
    }

    remove_field_from_tx_extra<tx_extra_additional_pub_keys>(tx.extra);

    // ── HF22: token amount-commitment binding (deploy + mint + burn) ─────────
    // Bind the publicly-declared token amount to a Pedersen commitment carried
    // in the TDO. C is set to literally equal the sum of the actual minted
    // zyphora outputs' real commitments (each built as amount*T_j + mask*G,
    // T_j = token_id + r_j*X -- see rct::commitToken), so the on-chain
    // "outputs sum to C" check is trivially satisfied by construction.  The
    // matching composition_proof (generated below over the tx prefix hash)
    // proves C - declared_amount*token_id opens to (sum_masks, secret_x_mint),
    // i.e. the commitment encodes exactly the declared amount with token_id
    // as the G,X-independent base, plus the X-component that the per-output
    // blinded token ids introduce (secret_x_mint = Σ(r_j*amount_j) over the
    // minted outputs). Together this forces sum(output amounts) ==
    // declared_amount, so an minter can't declare amount=1 while minting
    // outputs worth more (inflation). Ported/adapted from Zano
    // construct_tx_handle_ado + validate_token_operation_amount_commitment.
    bool     aop_required   = false;
    rct::scrubbed_key aop_mask     = rct::zero();
    rct::scrubbed_key aop_secret_x = rct::zero();
    rct::key aop_commitment = rct::zero(); // full TDO amount commitment C (used by the burn balance proof)
    crypto::token_id aop_token_id = crypto::null_tid; // mint token id, used as the surjection ring member
    uint64_t burned_token_amount = 0;                    // burn_token: publicly declared amount destroyed...
    crypto::token_id burned_token_id = crypto::null_tid; // ...and the token it is destroyed from
    if (tx.type == txtype::register_privacy_token || tx.type == txtype::mint_token || tx.type == txtype::burn_token)
    {
      tx_extra_token_descriptor_operation tdo{};
      if (!get_token_descriptor_operation_from_tx_extra(tx.extra, tdo))
      {
        LOG_ERROR("token tx is missing its token_descriptor_operation in tx.extra");
        return false;
      }

      uint64_t declared_amount = 0;
      crypto::token_id token_id = crypto::null_tid;
      if (tx.type == txtype::register_privacy_token)
      {
        declared_amount = tdo.descriptor.current_supply;
        token_id        = get_or_calculate_token_id(tdo);
      }
      else // mint_token
      {
        declared_amount = tdo.amount;
        token_id        = tdo.token_id;
      }

      // C is the TDO amount commitment.
      //
      // deploy/mint (mint): C is set to literally equal the sum of the actual
      // minted zyphora outputs' real commitments (each amount_j*T_j + mask_j*G,
      // T_j = token_id + r_j*X), so the on-chain "outputs sum to C" check is
      // satisfied by construction.  We also track the (mask, secret_x) opening
      // of C - declared_amount*token_id for the composition_proof below:
      // sum_masks = Σ mask_j (the G-component) and secret_x_mint = Σ(r_j*amount_j)
      // (the X-component the per-output blinded token ids introduce).  Together
      // this forces sum(output amounts) == declared_amount (no inflation).
      //
      // burn_token: nothing is emitted to outputs, so C is built directly as
      // declared_amount*token_id + mask*G with a fresh random mask (no per-output
      // blinded token ids => no X-component, so aop_secret_x stays zero).  The
      // zy_balance_proof below subtracts this same commitment from the spend
      // equation, proving the declared amount was destroyed.
      rct::key commitment_full = rct::identity();
      if (tx.type == txtype::burn_token)
      {
        rct::skGen(aop_mask);
        const rct::key& token_pt = rct::tid2rct(token_id);
        commitment_full = rct::commitToken(aop_mask, token_pt, declared_amount);
        aop_commitment  = commitment_full;
        burned_token_amount = declared_amount;
        burned_token_id     = token_id;
      }
      else
      {
        rct::scrubbed_key sum_masks     = rct::zero();
        rct::scrubbed_key secret_x_mint = rct::zero();
        {
          size_t out_idx = 0;
          for (const auto& d : destinations)
          {
            if (d.is_zyphora() && zy_out_pending[out_idx])
            {
              const auto& op = *zy_out_pending[out_idx];
              sc_add(sum_masks.bytes, sum_masks.bytes, op.amount_mask.bytes);
              rct::scrubbed_key r_amount;
              sc_mul(r_amount.bytes, op.blind_r.bytes, rct::d2h(d.amount).bytes);
              sc_add(secret_x_mint.bytes, secret_x_mint.bytes, r_amount.bytes);
              rct::addKeys(commitment_full, commitment_full, op.amount_commitment);
            }
            ++out_idx;
          }
        }
        aop_mask       = sum_masks;
        aop_secret_x   = secret_x_mint;
        aop_token_id   = token_id;
        aop_commitment = commitment_full;
      }

      tdo.amount_commitment = rct::rct2pk(commitment_full);
      tdo.fields = static_cast<uint8_t>(tdo.fields | token_field_amount_commitment);

      // Re-serialize the TDO (now carrying the commitment) so it becomes part of
      // the prefix hash that the composition_proof signs below.
      remove_field_from_tx_extra<tx_extra_token_descriptor_operation>(tx.extra);
      if (!add_token_descriptor_operation_to_tx_extra(tx.extra, tdo))
      {
        LOG_ERROR("failed to re-encode token_descriptor_operation with amount_commitment");
        return false;
      }

      aop_required = true;
    }

    LOG_PRINT_L2("tx pubkey: " << txkey_pub);
    if (need_additional_txkeys)
    {
      LOG_PRINT_L2("additional tx pubkeys: ");
      for (size_t i = 0; i < additional_tx_public_keys.size(); ++i)
        LOG_PRINT_L2(additional_tx_public_keys[i]);
      add_additional_tx_pub_keys_to_extra(tx.extra, additional_tx_public_keys);
    }

    if (!sort_tx_extra(tx.extra, tx.extra))
      return false;

    //check money
    if(summary_outs_money > summary_inputs_money )
    {
      LOG_ERROR("Transaction inputs money ("<< summary_inputs_money << ") less than outputs money (" << summary_outs_money << ")");
      return false;
    }

    // check token money: every privacy token must conserve EXACTLY, per token
    // id -- spent == sent (+ the declared amount for a burn). Unlike native BDX
    // there is no fee slack: the zy_balance_proof built below proves the
    // commitment residual lies in span(G, X), and any per-token difference
    // leaves a token_id term in it. The prover does not notice (it signs
    // whatever secrets it is handed), so without this check we would return a
    // tx that every node rejects. register/mint are exempt: their outputs are
    // newly emitted and bound by the TDO amount commitment instead.
    if (tx.type != txtype::register_privacy_token && tx.type != txtype::mint_token)
    {
      std::map<crypto::token_id, std::pair<uint64_t, uint64_t>> token_money; // token id -> (inputs, outputs)
      const auto add_token_money = [](uint64_t& sum, uint64_t amount) {
        if (amount > std::numeric_limits<uint64_t>::max() - sum)
          return false;
        sum += amount;
        return true;
      };
      bool token_money_ok = true;
      for (const auto& s : sources)
        if (s.is_zyphora())
          token_money_ok &= add_token_money(token_money[s.token_id].first, s.amount);
      for (const auto& d : destinations)
        if (d.is_zyphora())
          token_money_ok &= add_token_money(token_money[d.token_id].second, d.amount);
      if (tx.type == txtype::burn_token)
        token_money_ok &= add_token_money(token_money[burned_token_id].second, burned_token_amount);
      if (!token_money_ok)
      {
        LOG_ERROR("Cannot construct tx: privacy token amounts overflow");
        return false;
      }
      for (const auto& [tid, money] : token_money)
      {
        if (money.first != money.second)
        {
          LOG_ERROR("Cannot construct tx: privacy token " << tid << " inputs (" << money.first
                    << ") do not equal outputs" << (tx.type == txtype::burn_token && tid == burned_token_id ? " plus burned amount" : "")
                    << " (" << money.second << ")");
          return false;
        }
      }
    }

    // check for watch only wallet
    bool zero_secret_key = true;
    for (size_t i = 0; i < sizeof(sender_account_keys.m_spend_secret_key); ++i)
      zero_secret_key &= (sender_account_keys.m_spend_secret_key.data[i] == 0);
    if (zero_secret_key)
    {
      MDEBUG("Null secret key, skipping signatures");
    }

      if (tx.version == txversion::v1)
      {
          LOG_PRINT_L2("tx.version == txversion::v1");
          //generate ring signatures
          crypto::hash tx_prefix_hash;
          get_transaction_prefix_hash(tx, tx_prefix_hash);

          std::stringstream ss_ring_s;
          size_t i = 0;
          for(const tx_source_entry& src_entr:  sources)
          {
              ss_ring_s << "pub_keys:\n";
              std::vector<const crypto::public_key*> keys_ptrs;
              std::vector<crypto::public_key> keys(src_entr.outputs.size());
              size_t ii = 0;
              for(const tx_source_entry::output_entry& o: src_entr.outputs)
              {
                  keys[ii] = rct2pk(o.second.dest);
                  keys_ptrs.push_back(&keys[ii]);
                  ss_ring_s << o.second.dest << "\n";
                  ++ii;
              }

              tx.signatures.push_back(std::vector<crypto::signature>());
              std::vector<crypto::signature>& sigs = tx.signatures.back();
              sigs.resize(src_entr.outputs.size());
              if (!zero_secret_key)
                  crypto::generate_ring_signature(tx_prefix_hash, var::get<txin_to_key>(tx.vin[i]).k_image, keys_ptrs, in_contexts[i].in_ephemeral.sec, src_entr.real_output, sigs.data());
              ss_ring_s << "signatures:\n";
              std::for_each(sigs.begin(), sigs.end(), [&](const crypto::signature& s){ss_ring_s << s << "\n";});
              ss_ring_s << "prefix_hash:" << tx_prefix_hash << "\nin_ephemeral_key: " << in_contexts[i].in_ephemeral.sec << "\nreal_output: " << src_entr.real_output << "\n";
              i++;
          }

          MCINFO("construct_tx", "transaction_created: " << get_transaction_hash(tx) << "\n" << obj_to_json_str(tx) << "\n" << ss_ring_s.str());
    }
    else
    {

        size_t n_total_outs = sources[0].outputs.size(); // only for non-simple rct

        // the non-simple version is slightly smaller, but assumes all real inputs
        // are on the same index, so can only be used if there just one ring.
        LOG_PRINT_L2("sources.size:" << sources.size());
        LOG_PRINT_L2("range_proof_type" << static_cast<int>(rct_config.range_proof_type));
        bool use_simple_rct = sources.size() > 1 || rct_config.range_proof_type != rct::RangeProofType::Borromean;
        LOG_PRINT_L2("tx.version != txversion::v1 and use_simple_rct:" << use_simple_rct);
        if (!use_simple_rct)
        {
            LOG_PRINT_L2("not using simple rct");
            // non simple ringct requires all real inputs to be at the same index for all inputs
            for(const tx_source_entry& src_entr:  sources)
            {
                if(src_entr.real_output != sources.begin()->real_output)
                {
                    LOG_ERROR("All inputs must have the same index for non-simple ringct");
                    return false;
                }
            }

            // enforce same mixin for all outputs
            for (size_t i = 1; i < sources.size(); ++i) {
                if (n_total_outs != sources[i].outputs.size()) {
                    LOG_ERROR("Non-simple ringct transaction has varying ring size");
                    return false;
                }
            }
        }

          uint64_t amount_in = 0, amount_out = 0;
          rct::ctkeyV inSk;
          inSk.reserve(sources.size());
          // HF22: zyphora sources are excluded from the native genRctSimple
          // arrays below -- they're proven by their own ZY_sig instead, and
          // their amounts are token-denominated, not BDX. native_source_indices
          // maps a "native-only" position back to its real sources/tx.vin index.
          std::vector<size_t> native_source_indices;
          native_source_indices.reserve(sources.size());
          for (size_t i = 0; i < sources.size(); ++i)
            if (!sources[i].is_zyphora())
              native_source_indices.push_back(i);
          // mixRing indexing is done the other way round for simple
          rct::ctkeyM mixRing(use_simple_rct ? native_source_indices.size() : n_total_outs);
          rct::keyV dest_keys;
          rct::keyV native_amount_keys;
          std::vector<uint64_t> inamounts, outamounts;
          std::vector<unsigned int> index;
          std::vector<rct::multisig_kLRki> kLRki;
          for (size_t i : native_source_indices) {
              rct::ctkey ctkey;
              amount_in += sources[i].amount;
              inamounts.push_back(sources[i].amount);
              index.push_back(sources[i].real_output);
              // inSk: (secret key, mask)
              ctkey.dest = rct::sk2rct(in_contexts[i].in_ephemeral.sec);
              ctkey.mask = sources[i].mask;
              inSk.push_back(ctkey);
              memwipe(&ctkey, sizeof(rct::ctkey));
              // inPk: (public key, commitment)
              // will be done when filling in mixRing
              if (msout) {
                  kLRki.push_back(sources[i].multisig_kLRki);
              }
          }
          for (size_t i = 0; i < tx.vout.size(); ++i) {
              // tx_out_zyphora outputs carry their own commitments and are
              // not included in the legacy RCT dest_keys / outamounts vectors.
              if (std::holds_alternative<tx_out_zyphora>(tx.vout[i].target))
                continue;
              CHECK_AND_ASSERT_MES(std::holds_alternative<txout_to_key>(tx.vout[i].target), false,
                  "Unsupported output type for native RingCT");
              CHECK_AND_ASSERT_MES(i < amount_keys.size(), false,
                  "Missing amount key for native RingCT output");
              dest_keys.push_back(rct::pk2rct(var::get<txout_to_key>(tx.vout[i].target).key));
              native_amount_keys.push_back(amount_keys[i]);
              outamounts.push_back(tx.vout[i].amount);
              amount_out += tx.vout[i].amount;
          }
        if (use_simple_rct)
        {
            // mixRing indexing is done the other way round for simple
            for (size_t n = 0; n < native_source_indices.size(); ++n)
            {
                const tx_source_entry& src = sources[native_source_indices[n]];
                mixRing[n].resize(src.outputs.size());
                for (size_t m = 0; m < src.outputs.size(); ++m)
                {
                    mixRing[n][m] = src.outputs[m].second;
                }
            }
        }
        else {
            // Non-simple rct requires a single shared ring across all inputs,
            // which is incompatible with mixing in zyphora sources (proven
            // separately via ZY_sig); this path is only reachable when there
            // are no zyphora sources at all (use_simple_rct forced true otherwise).
            for (size_t i = 0; i < sources.size(); ++i) {
                mixRing[i].resize(sources[i].outputs.size());
                for (size_t n = 0; n < sources[i].outputs.size(); ++n) {
                    mixRing[i][n] = sources[i].outputs[n].second;
                }
            }
        }
        // fee
        if (!use_simple_rct && amount_in > amount_out)
            outamounts.push_back(amount_in - amount_out);

          if (tx_params.burn_fixed) {
              if (amount_in < amount_out + tx_params.burn_fixed) {
                  LOG_ERROR("invalid burn amount: tx does not have enough unspent funds available; amount_in: "
                                    << std::to_string(amount_in) << "; amount_out + tx_params.burn_fixed: "
                                    << std::to_string(amount_out) << " + " << std::to_string(tx_params.burn_fixed));
                  return false;
              }
              remove_field_from_tx_extra<tx_extra_burn>(
                      tx.extra); // doesn't have to be present (but the wallet puts a dummy here as a safety to avoid growing the tx)
              if (!add_burned_amount_to_tx_extra(tx.extra, tx_params.burn_fixed)) {
                  LOG_ERROR("failed to add burn amount to tx extra");
                  return false;
              }
          }

          // ── HF22: open the registration collateral output to consensus ──────
          // A register_privacy_token tx locks a native collateral output instead
          // of burning anything, but its amount is hidden in a Pedersen
          // commitment that a validator cannot open. Publish the amount together
          // with that output's blinding mask so the daemon can recompute the
          // commitment and check it. The collateral is the sole native output
          // carrying a non-zero unlock time (change and ordinary outputs are
          // unlocked). This has to run here: the mask depends on amount_keys,
          // which only exist after the output loop above, and tx.extra must be
          // final before the prefix hash below is signed.
          if (tx.type == txtype::register_privacy_token)
          {
              size_t collateral_index = tx.vout.size();
              for (size_t i = 0; i < tx.vout.size(); ++i)
              {
                  if (!std::holds_alternative<txout_to_key>(tx.vout[i].target))
                      continue;
                  if (tx.get_unlock_time(i) == 0 || tx.get_unlock_time(i) >= cryptonote::MAX_BLOCK_NUMBER)
                      continue; // must be locked, and locked by BLOCK HEIGHT
                  if (tx.vout[i].amount < tokens::registration_collateral_amount(tx_params.nettype))
                      continue;
                  collateral_index = i;
                  break;
              }
              CHECK_AND_ASSERT_MES(collateral_index < tx.vout.size(), false,
                  "register_privacy_token tx is missing its height-locked native collateral output of at least "
                      << tokens::registration_collateral_amount(tx_params.nettype));
              CHECK_AND_ASSERT_MES(collateral_index < amount_keys.size(), false,
                  "Missing amount key for the collateral output");

              tx_extra_collateral_lock collateral_lock{};
              collateral_lock.amount       = tx.vout[collateral_index].amount; // still plaintext, zeroed just below
              collateral_lock.mask         = rct::genCommitmentMask(amount_keys[collateral_index]);
              collateral_lock.output_index = static_cast<uint8_t>(collateral_index);

              remove_field_from_tx_extra<tx_extra_collateral_lock>(tx.extra);
              if (!add_collateral_lock_to_tx_extra(tx.extra, collateral_lock)) {
                  LOG_ERROR("failed to add collateral lock to tx extra");
                  return false;
              }
          }

          // zero out all amounts to mask rct outputs, real amounts are now encrypted
          for (size_t i = 0; i < tx.vin.size(); ++i) {
              if (sources[i].rct && !sources[i].is_zyphora())
                  var::get<txin_to_key>(tx.vin[i]).amount = 0;
          }
          for (size_t i = 0; i < tx.vout.size(); ++i)
              tx.vout[i].amount = 0;

          crypto::hash tx_prefix_hash;
          get_transaction_prefix_hash(tx, tx_prefix_hash, hwdev);

          // HF22: the native RingCT signature must be generated here, before
          // the token-proof binding message below -- that message is hashed
          // from the *finalized* tx.rct_signatures (to match what
          // rct::verTokenProofs recomputes on the consensus side), so
          // tx.rct_signatures can't still be its default-constructed (empty
          // mixRing) state when get_hf22_token_proof_message runs.
          rct::ctkeyV outSk;
          if (use_simple_rct) {
              LOG_PRINT_L2("genRctSimple");
              tx.rct_signatures = rct::genRctSimple(rct::hash2rct(tx_prefix_hash), inSk, dest_keys, inamounts,
                                                    outamounts,
                                                    amount_in - amount_out, mixRing, native_amount_keys, msout ? &kLRki : NULL,
                                                    msout, index, outSk, rct_config, hwdev,
                                                    tx_params.hf_version >= feature::PRIVACY_TOKENS);
          }
          else {
              LOG_PRINT_L2("genRct");
              tx.rct_signatures = rct::genRct(rct::hash2rct(tx_prefix_hash), inSk, dest_keys, outamounts, mixRing,
                                              native_amount_keys, msout ? &kLRki[0] : NULL, msout, sources[0].real_output,
                                              outSk, rct_config, hwdev); // same index assumption

          }

          // ── HF22: pseudo-output masks stay fresh random scalars ─────────────
          // The G-component of the balance residual (sum of pseudo-out masks
          // minus sum of zy output masks) is deliberately NOT forced to zero.
          // Output masks are derivation-bound (the recipient recomputes them
          // while scanning), so a deterministic pseudo-out mask would be a
          // known value to a recipient who owns every token output of the tx
          // (a send with no token change). They could then strip mask*G from
          // the public pseudo_out_amount_commitment, leaving amount*T_real,
          // and match it against each ring member's public blinded token id
          // -- unmasking the real spend. Instead the random mask delta is
          // carried as the G-leg secret of the linear-composition balance
          // proof below.

          // HF22: shared binding message for ZY_sig and token surjection
          // proofs. Must match rct::verTokenProofs on the consensus side
          // bit-for-bit -- it recomputes this same value from the finalized
          // tx (vin/vout/rct_signatures) plus each input's resolved ring,
          // which for us is just sources[i].outputs (the same ctkeys the
          // consensus side resolves from the chain).
          rct::ctkeyM input_rings(sources.size());
          for (size_t i = 0; i < sources.size(); ++i)
          {
            input_rings[i].reserve(sources[i].outputs.size());
            for (const auto& oe : sources[i].outputs)
              input_rings[i].push_back(oe.second);
          }
          const rct::key token_proof_message = rct::get_hf22_token_proof_message(tx, input_rings, hwdev);

          if (!zero_secret_key)
          {
          // ── HF22: token surjection proof (BGE) for zyphora outputs ─────────
          // Proves each zyphora output's blinded_token_id is a valid blinding
          // of one of the tx's legitimate token sources, without revealing which
          // one -- this is what stops a tx from "minting" an arbitrary token.
          //
          // Ring members (one BGE proof per zy output, hidden real index):
          //   - every spent zy input's pseudo-blinded token id (T^p_i), and
          //   - for register_privacy_token/mint_token, the token-descriptor-operation's
          //     own token id H_tdo as a single extra ring member (mirrors Zano's
          //     generate_token_surjection_proof_hf6 "token emission" ring member,
          //     ogc.ao_token_id_pt). Without this, a multi-output mint could bind
          //     output#1 to a DIFFERENT existing token B and output#2 to a garbage
          //     token chosen so the weighted sum still equals declared*H_tdo --
          //     the composition_proof only constrains that weighted sum, not each
          //     output's hidden token id, so this would inflate token B. The
          //     per-output surjection closes that hole.
          //
          // Native coin (txin_to_key/txout_to_key) never carries an token id
          // (is_zyphora() is `token_id != null_tid`), so native fee/change
          // inputs never need a ring slot here.
          {
            bool any_zy_outputs = false;
            for (const auto& op : zy_out_pending)
              if (op) { any_zy_outputs = true; break; }

            // Compact ring: one entry per zy input, in source order, plus a
            // mapping from sources[] index back to ring[] index.
            rct::keyV ring;
            std::vector<size_t> source_to_ring_index(sources.size(), SIZE_MAX);
            for (size_t i = 0; i < sources.size(); ++i)
            {
              if (!zy_pending[i])
                continue;
              source_to_ring_index[i] = ring.size();
              ring.push_back(zy_pending[i]->pseudo_out_blinded_token_id);
            }

            // Token-emission ring member: H_tdo (the plain mint token id point,
            // no X offset). Appended last so verTokenProofs can reconstruct it
            // at the same index (it likewise appends H_tdo after the zy-input
            // pseudo-outs). For a pure mint with no zy input this is the only
            // ring member.
            size_t mint_ring_index = SIZE_MAX;
            if (aop_required && aop_token_id != crypto::null_tid)
            {
              mint_ring_index = ring.size();
              ring.push_back(rct::tid2rct(aop_token_id));
            }

            if (!ring.empty() && any_zy_outputs)
            {
              rct::zy_token_surjection_proof asp{};
              for (size_t j = 0; j < zy_out_pending.size(); ++j)
              {
                if (!zy_out_pending[j])
                  continue;
                const auto& out_p = zy_out_pending[j].value();

                // Find which legitimate token source matches this output's token
                // id: first the spent zy inputs, then the token-emission member.
                size_t real_index = SIZE_MAX;
                rct::scrubbed_key r;
                for (size_t i = 0; i < sources.size(); ++i)
                {
                  if (source_to_ring_index[i] == SIZE_MAX)
                    continue; // native source, not in the ring
                  if (rct::tid2rct(sources[i].token_id) == out_p.token_id_rct)
                  {
                    real_index = source_to_ring_index[i];
                    // r = s_j - real_r_i - pseudo_r_i, so that ring[real_index] + r*X == T_j
                    // when the underlying token ids match (T_j == token_id + s_j*X,
                    // ring[real_index] == pseudo_T_i == token_id + (real_r_i+pseudo_r_i)*X,
                    // since pseudo_T_i is now built as an offset from T_real, not raw token_id).
                    rct::scrubbed_key real_plus_pseudo_r;
                    sc_add(real_plus_pseudo_r.bytes, zy_pending[i]->real_r.bytes, zy_pending[i]->pseudo_token_r.bytes);
                    sc_sub(r.bytes, out_p.blind_r.bytes, real_plus_pseudo_r.bytes);
                    break;
                  }
                }
                if (real_index == SIZE_MAX && mint_ring_index != SIZE_MAX &&
                    rct::tid2rct(aop_token_id) == out_p.token_id_rct)
                {
                  real_index = mint_ring_index;
                  // ring[mint_ring_index] == H_tdo (no X offset), T_j == H_tdo + s_j*X,
                  // so ring[mint_ring_index] + r*X == T_j with r == s_j == blind_r.
                  r = out_p.blind_r;
                }
                CHECK_AND_ASSERT_MES(real_index != SIZE_MAX, false,
                  "surjection proof: output #" << j << "'s token id is neither among the spent zy inputs nor the minted token");

                crypto::BGE_proof_s bge{};
                if (!crypto::generate_BGE_proof(token_proof_message, ring, out_p.T, r, real_index, bge))
                {
                  LOG_ERROR("Failed to generate BGE surjection proof for output #" << j);
                  return false;
                }
                MTRACE("BGE_Gen: output=" << j << " message=" << token_proof_message
                         << " ring_size=" << ring.size()
                         << " ring0=" << ring.front()
                         << " T=" << out_p.T
                         << " A=" << bge.A
                         << " B=" << bge.B
                         << " Pk0=" << (bge.Pk.empty() ? rct::zero() : bge.Pk.front()));
                asp.bge_proofs.push_back(std::move(bge));
              }
              tx.token_proofs.push_back(std::move(asp));
            }
          }

          // ── HF22: token balance proof (conservation/burn statement) ─────────
          // Proves sum(input amount commitments) - sum(output amount
          // commitments) opens to a zero amount, i.e. nothing was minted or
          // destroyed by this spend. Required by verTokenProofs whenever the
          // tx has any zy input. Commitments are built as C = amount*T + mask*G
          // with T a per-input/per-output blinded token id (T = token_id +
          // r*X, see rct::commitToken). The residual therefore lies in
          // span(G, X):
          //   mask_delta = Σ_inputs(pseudo_mask_i) - Σ_outputs(mask_j)   (over G)
          //   secret_x   = Σ_inputs(real_r_i * amount_i) - Σ_outputs(r_j * amount_j)  (over X)
          // (each input's real_r_i is the SAME blinding scalar used to build
          // its pseudo_out_amount_commitment -- see T_real in the zy input
          // loop above; each output's r_j is its own token-id blinding scalar).
          // generate_linear_composition_proof shows P = mask_delta*G +
          // secret_x*X: since token-id points are hash-to-point, P lying in
          // span(G, X) proves the token-id component of the residual is zero.
          // mask_delta is intentionally random (see the pseudo-output note
          // above) so the recipient of the tx's token outputs learns nothing
          // about which ring member is the real spend. Binding to this exact
          // tx comes from token_proof_message, which hashes the finalized tx
          // (prefix hash included, hence the tx pubkey too).
          {
            bool has_zy_inputs = false;
            for (const auto& p : zy_pending)
              if (p) { has_zy_inputs = true; break; }

            // Emission txs (register/mint) always carry a balance proof: their
            // TDO amount commitment joins the input side of the conservation
            // statement, so the declared emission equals exactly
            // the token value entering the outputs beyond any spent inputs.
            const bool is_emission = tx_params.tx_type == txtype::register_privacy_token
                                  || tx_params.tx_type == txtype::mint_token;

            if (has_zy_inputs || is_emission)
            {
              rct::key sum_in_C = rct::identity();
              rct::scrubbed_key secret_x_in = rct::zero();
              rct::scrubbed_key mask_delta = rct::zero();
              for (size_t i = 0; i < zy_pending.size(); ++i)
              {
                const auto& p = zy_pending[i];
                if (!p)
                  continue;
                rct::addKeys(sum_in_C, sum_in_C, p->pseudo_out_amount_commitment);
                rct::scrubbed_key r_amount;
                sc_mul(r_amount.bytes, p->real_r.bytes, rct::d2h(sources[i].amount).bytes);
                sc_add(secret_x_in.bytes, secret_x_in.bytes, r_amount.bytes);
                sc_add(mask_delta.bytes, mask_delta.bytes, p->pseudo_amount_mask.bytes);
              }

              rct::key sum_out_C = rct::identity();
              rct::scrubbed_key secret_x_out = rct::zero();
              for (size_t j = 0; j < zy_out_pending.size(); ++j)
              {
                const auto& op = zy_out_pending[j];
                if (!op)
                  continue;
                rct::addKeys(sum_out_C, sum_out_C, op->amount_commitment);
                rct::scrubbed_key r_amount;
                sc_mul(r_amount.bytes, op->blind_r.bytes, rct::d2h(destinations[j].amount).bytes);
                sc_add(secret_x_out.bytes, secret_x_out.bytes, r_amount.bytes);
                sc_sub(mask_delta.bytes, mask_delta.bytes, op->amount_mask.bytes);
              }

              rct::key P;
              rct::subKeys(P, sum_in_C, sum_out_C);

              rct::scrubbed_key secret_x;
              sc_sub(secret_x.bytes, secret_x_in.bytes, secret_x_out.bytes);

              if (tx_params.tx_type == txtype::burn_token)
              {
                // Subtract the publicly-declared burn commitment
                // (aop_commitment = declared_amount*token_id + aop_mask*G, no
                // X-component) from the residual; its mask joins the G-leg
                // secret of the representation proof below.
                rct::subKeys(P, P, aop_commitment);
                sc_sub(mask_delta.bytes, mask_delta.bytes, aop_mask.bytes);
              }
              else if (is_emission)
              {
                // Add the declared emission commitment (aop_commitment =
                // declared_amount*token_id + aop_mask*G + aop_secret_x*X, built
                // from the minted outputs above) to the input side; its G and X
                // openings join the proof secrets. With C == sum of the minted
                // output commitments and no token inputs this yields P == 0 with
                // zero secrets, which is a valid (if trivial) statement.
                rct::addKeys(P, P, aop_commitment);
                sc_add(mask_delta.bytes, mask_delta.bytes, aop_mask.bytes);
                sc_add(secret_x.bytes, secret_x.bytes, aop_secret_x.bytes);
              }

              rct::zy_balance_proof bal{};
              bal.P = P;
              if (!crypto::generate_linear_composition_proof(token_proof_message, P,
                                                             mask_delta, secret_x, bal.lcp))
              {
                LOG_ERROR("Failed to generate zy_balance_proof");
                return false;
              }
              tx.token_proofs.push_back(std::move(bal));
            }
          }

          // ── HF22: token outputs range proof (overflow/inflation guard) ──────
          // Without this, a malicious sender could encode an output amount at
          // or past 2^64 (wrapping mod the curve order) -- the balance proof
          // above only checks conservation, not range, so it can't catch this
          // on its own. See token_proofs.h's vector_ug_aggregation_proof_s for
          // the full design (adapted from Zano's zy_outs_range_proof).
          {
            // Amounts and masks are secret: keep them in wiped vectors, reserved
            // once so that push_back never reallocates and strands a copy.
            rct::scrubbed_keyV amounts, real_masks, aux_masks;
            rct::keyV real_commitments, tags;
            amounts.reserve(zy_out_pending.size());
            real_masks.reserve(zy_out_pending.size());
            aux_masks.reserve(zy_out_pending.size());
            for (size_t j = 0; j < zy_out_pending.size(); ++j)
            {
              if (!zy_out_pending[j])
                continue;
              const auto& out_p = zy_out_pending[j].value();
              amounts.push_back(rct::d2h(destinations[j].amount));
              real_masks.push_back(out_p.amount_mask);
              rct::skGen(aux_masks.emplace_back());
              real_commitments.push_back(out_p.amount_commitment);
              // tags[j] must be this output's own T (not the plaintext
              // token_id) -- it's the base real_commitments[j] was actually
              // built on (see rct::commitToken / the output-construction loop
              // above), and the aggregation proof checks real_commitments[j]
              // against "tags[j] + w*H" directly.
              tags.push_back(out_p.T);
            }

            if (!amounts.empty())
            {
              rct::BulletproofPlus bpp = rct::bulletproof_plus_PROVE(amounts, aux_masks);
              CHECK_AND_ASSERT_MES(bpp.V.size() == amounts.size(), false, "bulletproof_plus_PROVE returned unexpected V size");

              rct::keyV aux_commitments(amounts.size());
              for (size_t j = 0; j < amounts.size(); ++j)
                aux_commitments[j] = rct::scalarmult8(bpp.V[j]);

              rct::zy_outs_range_proof range_proof{};
              if (!crypto::generate_vector_ug_aggregation_proof(token_proof_message, amounts, real_masks, aux_masks,
                                                                real_commitments, aux_commitments, tags,
                                                                range_proof.aggregation_proof))
              {
                LOG_ERROR("Failed to generate zy_outs_range_proof aggregation proof");
                return false;
              }
              range_proof.bpp = std::move(bpp);
              tx.token_proofs.push_back(std::move(range_proof));
            }
          }

          // ── HF22: token amount-commitment proof (deploy + mint + burn) ──────
          // Proves the TDO's amount_commitment encodes exactly the declared
          // amount with the token_id as the G,X-independent base:
          //   A = C - declared_amount*token_id = sum_masks*G + secret_x_mint*X
          if (aop_required)
          {
            rct::key A = rct::addKeys(rct::scalarmultBase(aop_mask), rct::scalarmultX(aop_secret_x)); // A = sum_masks*G + secret_x_mint*X
            rct::token_operation_proof aop{};
            if (!crypto::generate_linear_composition_proof(rct::hash2rct(tx_prefix_hash), A, aop_mask, aop_secret_x, aop.composition_proof))
            {
              LOG_ERROR("Failed to generate token amount-commitment composition_proof");
              return false;
            }
            aop.flags = 1; // composition_proof present
            tx.token_proofs.push_back(std::move(aop));
            MINFO("Attached token amount-commitment proof for "
                  << (tx.type == txtype::register_privacy_token ? "deploy"
                      : tx.type == txtype::mint_token ? "mint" : "burn")
                  << " tx");
          }

          // ── HF22: token ownership proof (register + mint + update) ──────────
          // Schnorr signature with the owner spend key over the tx prefix hash,
          // verified on-chain against descriptor.owner. For mint/update it
          // proves the owner authorized the emission/change (the minted amount
          // is constrained by the amount-commitment proof above, the
          // zy_balance_proof it feeds into, and the supply cap; the native BDX
          // fee side is balanced by genRctSimple below). For register it binds
          // the initial-supply outputs (covered by the prefix hash) to the
          // DECLARED owner, so a mempool watcher cannot replay the registration
          // with the supply redirected to their own outputs.
          if (tx_params.tx_type == txtype::register_privacy_token || tx_params.tx_type == txtype::mint_token || tx_params.tx_type == txtype::update_token)
          {
            rct::token_operation_ownership_proof ownership_proof{};
            // Signs the prefix hash together with every proof attached above, so
            // that none of them can be replaced without the owner's key. This
            // must stay the last entry pushed to tx.token_proofs.
            const rct::key ownership_message = rct::get_hf22_token_ownership_message(rct::hash2rct(tx_prefix_hash), tx.token_proofs);
            if (!crypto::generate_schnorr_sig(ownership_message, rct::pk2rct(sender_account_keys.m_account_address.m_spend_public_key), rct::sk2rct(sender_account_keys.m_spend_secret_key), ownership_proof.sig))
            {
              LOG_ERROR("Failed to generate token ownership proof");
              return false;
            }
            tx.token_proofs.push_back(std::move(ownership_proof));
            MINFO("Attached ownership proof for register/mint/update token tx");
          }

          // ── HF22: ZY_sig generation for zyphora inputs ──────────────────────
          // Made last: each ZY_sig signs the proof message together with every
          // token proof attached above (rct::get_hf22_token_sig_message), so
          // tx.token_proofs must be final here. Several of those proofs are built
          // only from output secrets the recipient also knows; without this a
          // recipient could swap them for other valid proofs and change the tx
          // hash. zy_pending is index-aligned with the final tx.vin order, so
          // the resulting ZY_sigs come out in the same relative order as their
          // zyphora inputs (matching verTokenProofs's matching convention).
          {
            const rct::key zy_sig_message = rct::get_hf22_token_sig_message(token_proof_message, tx.token_proofs);
            for (size_t i = 0; i < zy_pending.size(); ++i)
            {
              if (!zy_pending[i])
                continue;
              const auto& p = *zy_pending[i];
              rct::ZY_sig zy_sig = rct::genZYSig(zy_sig_message, p.ring_P, p.ring_A, p.ring_T,
                                                 p.spend_secret, p.amount_mask_diff, p.token_mask_diff,
                                                 p.pseudo_out_amount_commitment, p.pseudo_out_blinded_token_id,
                                                 p.real_index);
              // ZY_sig lives under the tx's signatures (tx.zy_sig), not in
              // token_proofs -- see transaction::zy_sig (cryptonote_basic.h).
              tx.zy_sig.push_back(std::move(zy_sig));
            }
          }
          } // if (!zero_secret_key)

          memwipe(inSk.data(), inSk.size() * sizeof(rct::ctkey));

          // outSk only covers the native (non-zyphora) RingCT outputs:
          // tx_out_zyphora outputs carry their own commitments/masks and are
          // skipped when building dest_keys/outamounts above, so they never
          // enter outSk. Compare against the native output count, not the full
          // tx.vout size (which also includes privacy-token outputs).
          size_t native_out_count = 0;
          for (const auto& o : tx.vout)
            if (!std::holds_alternative<tx_out_zyphora>(o.target))
              ++native_out_count;
          CHECK_AND_ASSERT_MES(native_out_count == outSk.size(), false, "outSk size does not match native (non-zyphora) vout count");

          MCINFO("construct_tx",
                 "transaction_created: " << get_transaction_hash(tx) << "\n" << obj_to_json_str(tx) << "\n");
    }
    tx.invalidate_hashes();

    return true;
  }
  //---------------------------------------------------------------
  bool construct_tx_and_get_tx_key(const account_keys& sender_account_keys, const std::unordered_map<crypto::public_key, subaddress_index>& subaddresses, std::vector<tx_source_entry>& sources, std::vector<tx_destination_entry>& destinations, const std::optional<cryptonote::tx_destination_entry>& change_addr, const std::vector<uint8_t> &extra, transaction& tx, uint64_t unlock_time, crypto::secret_key &tx_key, std::vector<crypto::secret_key> &additional_tx_keys, const rct::RCTConfig &rct_config, rct::multisig_out *msout, beldex_construct_tx_params const &tx_params)
  {
    hw::device &hwdev = sender_account_keys.get_device();
    hwdev.open_tx(tx_key, transaction::get_max_version_for_hf(tx_params.hf_version), tx_params.tx_type);
    try {
      // figure out if we need to make additional tx pubkeys
      size_t num_stdaddresses = 0;
      size_t num_subaddresses = 0;
      account_public_address single_dest_subaddress;
      classify_addresses(destinations, change_addr, num_stdaddresses, num_subaddresses, single_dest_subaddress);
      bool need_additional_txkeys = need_additional_tx_keys(num_stdaddresses, num_subaddresses, tx_has_zyphora_content(tx_params, sources, destinations));
      if (need_additional_txkeys)
      {
        additional_tx_keys.clear();
        for (const auto &d: destinations)
          additional_tx_keys.push_back(keypair{sender_account_keys.get_device()}.sec);
      }

      bool r = construct_tx_with_tx_key(sender_account_keys, subaddresses, sources, destinations, change_addr, extra, tx, unlock_time, tx_key, additional_tx_keys, rct_config, msout, true /*shuffle_outs*/, tx_params);
      hwdev.close_tx();
      return r;
    } catch(...) {
      hwdev.close_tx();
      throw;
    }
  }
  //---------------------------------------------------------------
  bool construct_tx(const account_keys& sender_account_keys, std::vector<tx_source_entry> &sources, const std::vector<tx_destination_entry>& destinations, const std::optional<cryptonote::tx_destination_entry>& change_addr, const std::vector<uint8_t> &extra, transaction& tx, uint64_t unlock_time, const beldex_construct_tx_params &tx_params)
  {
     std::unordered_map<crypto::public_key, cryptonote::subaddress_index> subaddresses;
     subaddresses[sender_account_keys.m_account_address.m_spend_public_key] = {0,0};
     crypto::secret_key tx_key;
     std::vector<crypto::secret_key> additional_tx_keys;
     std::vector<tx_destination_entry> destinations_copy = destinations;

     // Always construct CLSAG transactions.  They weren't actually acceptable before HF 16, but
     // they are now for our fake networks (which we need to do because we no longer have pre-CLSAG
     // tx generation code).
     rct::RCTConfig rct_config{
              tx_params.hf_version < hf::hf10_bulletproofs ? rct::RangeProofType::Borromean : rct::RangeProofType::PaddedBulletproof,
              tx_params.hf_version >= feature::CLSAG ? 3 : tx_params.hf_version >= feature::SMALLER_BP ? 2 : 1
      };

     return construct_tx_and_get_tx_key(sender_account_keys, subaddresses, sources, destinations_copy, change_addr, extra, tx, unlock_time, tx_key, additional_tx_keys, rct_config, NULL, tx_params);
  }
  //---------------------------------------------------------------
  bool generate_genesis_block(block& bl, network_type nettype)
  {
      const auto& conf = get_config(nettype);
    //genesis block
    bl = {};

    CHECK_AND_ASSERT_MES(oxenc::is_hex(conf.GENESIS_TX), false, "failed to parse coinbase tx from hard coded blob");
    std::string tx_bl = oxenc::from_hex(conf.GENESIS_TX);
    bool r = parse_and_validate_tx_from_blob(tx_bl, bl.miner_tx);
    CHECK_AND_ASSERT_MES(r, false, "failed to parse coinbase tx from hard coded blob");
    bl.major_version = hf::hf1;
    bl.minor_version = 0;
    bl.timestamp = 0;
    bl.nonce = conf.GENESIS_NONCE;
    miner::find_nonce_for_given_block([](const cryptonote::block &b, uint64_t height, unsigned int threads, crypto::hash &hash){
      hash = cryptonote::get_block_longhash(network_type::UNDEFINED, cryptonote::randomx_longhash_context(NULL, b, height), b, height, threads);
      return true;
    }, bl, 1, 0);
    bl.invalidate_hashes();
    return true;
  }
  //---------------------------------------------------------------
  crypto::hash get_altblock_longhash(cryptonote::network_type nettype, randomx_longhash_context const &randomx_context, const block& b, uint64_t height)
  {
    crypto::hash result = {};
    if (nettype == network_type::FAKECHAIN || b.major_version < hf::hf13_checkpointing)
    {
      result = get_block_longhash(nettype, randomx_context, b, height, 0);
    }
    else
    {
      blobdata bd = get_block_hashing_blob(b);
      rx_slow_hash(randomx_context.current_blockchain_height, randomx_context.seed_height, randomx_context.seed_block_hash.data, bd.data(), bd.size(), result.data, 0, 1);
    }

    return result;
  }

  randomx_longhash_context::randomx_longhash_context(const Blockchain *pbc,
                                                     const block &b /*block to longhash*/,
                                                     const uint64_t height)
  {
    *this = {};
    if (b.major_version >= hf::hf13_checkpointing)
    {
      if (pbc) // null only happens when generating genesis block, 0 init randomx is ok
      {
        seed_height               = rx_seedheight(height);
        seed_block_hash           = pbc->get_pending_block_id_by_height(seed_height);
        current_blockchain_height = pbc->get_current_blockchain_height();
      }
    }
  }

  crypto::hash get_block_longhash(cryptonote::network_type nettype, randomx_longhash_context const &randomx_context, const block& b, uint64_t height, int miners)
  {
    crypto::hash result      = {};
    const blobdata bd        = get_block_hashing_blob(b);
    const auto hf_version = b.major_version;

#if defined(BELDEX_INTEGRATION_TESTS)
    miners = 0;
#endif

    crypto::cn_slow_hash_type cn_type = cn_slow_hash_type::heavy_v1;
    if (nettype == network_type::FAKECHAIN)
    {
      cn_type = cn_slow_hash_type::turtle_lite_v2;
    }
    else
    {
      if (hf_version >= hf::hf13_checkpointing)
      {
        rx_slow_hash(randomx_context.current_blockchain_height,
                     randomx_context.seed_height,
                     randomx_context.seed_block_hash.data,
                     bd.data(),
                     bd.size(),
                     result.data,
                     miners,
                     0);
        return result;
      }

      if (hf_version >= hf::hf11_infinite_staking)
        cn_type = cn_slow_hash_type::turtle_lite_v2;
      else if (hf_version >= hf::hf7)
        cn_type = crypto::cn_slow_hash_type::heavy_v2;
    }

    crypto::cn_slow_hash(bd.data(), bd.size(), result, cn_type);
    return result;
  }

  crypto::hash get_block_longhash_w_blockchain(cryptonote::network_type nettype, const Blockchain *pbc, const block& b, uint64_t height, int miners)
  {
    crypto::hash result = get_block_longhash(nettype,randomx_longhash_context(pbc, b, height), b, height, miners);
    return result;
  }

  void get_block_longhash_reorg(const uint64_t split_height)
  {
    rx_reorg(split_height);
  }
}

// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// get_token_list with an owner filter is a public daemon call, and finding an
// owner's tokens means reading the state of every token. The owner index does
// that scan once per chain tip instead of once per request.

#include "gtest/gtest.h"

#include <stdexcept>

#include "rpc/token_owner_index.h"

namespace
{
  using cryptonote::rpc::token_owner_index;

  crypto::token_id tid(unsigned char i)
  {
    crypto::token_id id{};
    id.data[0] = static_cast<char>(i);
    return id;
  }
}

TEST(TokenOwnerIndex, scans_once_per_tip)
{
  const auto alice = crypto::rand<crypto::public_key>();
  const auto bob = crypto::rand<crypto::public_key>();
  const auto nobody = crypto::rand<crypto::public_key>();
  const auto tip = crypto::rand<crypto::hash>();

  int scans = 0;
  const auto scan = [&](token_owner_index::owner_map& owners) {
    ++scans;
    owners[alice] = {tid(1), tid(3)};
    owners[bob] = {tid(2)};
  };

  token_owner_index index;
  EXPECT_EQ(index.owned_by(tip, alice, scan), (std::vector<crypto::token_id>{tid(1), tid(3)}));
  EXPECT_EQ(index.owned_by(tip, bob, scan), (std::vector<crypto::token_id>{tid(2)}));
  EXPECT_TRUE(index.owned_by(tip, nobody, scan).empty());
  EXPECT_EQ(index.owned_by(tip, alice, scan).size(), 2u);
  EXPECT_EQ(scans, 1);
}

TEST(TokenOwnerIndex, new_tip_is_scanned_again)
{
  const auto alice = crypto::rand<crypto::public_key>();
  const auto bob = crypto::rand<crypto::public_key>();
  const auto tip1 = crypto::rand<crypto::hash>();
  const auto tip2 = crypto::rand<crypto::hash>();

  token_owner_index index;
  int scans = 0;
  // at tip1 alice owns the token; by tip2 ownership has moved to bob
  EXPECT_EQ(index.owned_by(tip1, alice, [&](auto& owners) { ++scans; owners[alice] = {tid(1)}; }).size(), 1u);
  const auto at_tip2 = [&](token_owner_index::owner_map& owners) { ++scans; owners[bob] = {tid(1)}; };
  EXPECT_TRUE(index.owned_by(tip2, alice, at_tip2).empty());
  EXPECT_EQ(index.owned_by(tip2, bob, at_tip2).size(), 1u);
  EXPECT_EQ(scans, 2);

  // going back to an earlier tip (a reorg) is a different tip again
  EXPECT_EQ(index.owned_by(tip1, alice, [&](auto& owners) { ++scans; owners[alice] = {tid(1)}; }).size(), 1u);
  EXPECT_EQ(scans, 3);
}

TEST(TokenOwnerIndex, failed_scan_is_not_cached)
{
  const auto alice = crypto::rand<crypto::public_key>();
  const auto tip = crypto::rand<crypto::hash>();

  token_owner_index index;
  EXPECT_THROW(index.owned_by(tip, alice, [](auto& owners) {
    owners[crypto::rand<crypto::public_key>()] = {tid(9)};
    throw std::runtime_error{"cannot load token state"};
  }), std::runtime_error);

  int scans = 0;
  EXPECT_EQ(index.owned_by(tip, alice, [&](auto& owners) { ++scans; owners[alice] = {tid(1)}; }).size(), 1u);
  EXPECT_EQ(scans, 1);
}

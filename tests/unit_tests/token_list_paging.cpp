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

#include "wallet/wallet2.h"

namespace
{
  const std::string OWNER(64, 'a');
  const std::string OTHER(64, 'b');

  nlohmann::json token(uint64_t n, const std::string& owner = OWNER)
  {
    return {{"token_id", std::to_string(n)}, {"owner", owner}};
  }

  // A daemon holding `total` tokens of OWNER that serves the page asked for.
  struct fake_daemon
  {
    uint64_t total;
    uint64_t calls = 0;

    nlohmann::json operator()(const nlohmann::json& params)
    {
      ++calls;
      const uint64_t offset = params.at("offset").get<uint64_t>();
      const uint64_t count = params.at("count").get<uint64_t>();
      nlohmann::json tokens = nlohmann::json::array();
      for (uint64_t i = offset; i < total && i - offset < count; ++i)
        tokens.push_back(token(i));
      return {{"tokens", std::move(tokens)}, {"total_count", total}};
    }
  };
}

TEST(TokenListPaging, pages_until_total_count_is_reached)
{
  const uint64_t page = tools::wallet2::TOKEN_LIST_PAGE_SIZE;
  fake_daemon daemon{2 * page + 7};
  const auto owned = tools::wallet2::collect_owned_tokens(OWNER, std::ref(daemon));

  ASSERT_EQ(owned.size(), 2 * page + 7);
  EXPECT_EQ(daemon.calls, 3u);
  EXPECT_EQ(owned.front().at("token_id"), "0");
  EXPECT_EQ(owned.back().at("token_id"), std::to_string(2 * page + 6));
}

TEST(TokenListPaging, asks_the_daemon_for_the_owner_with_info)
{
  nlohmann::json seen;
  const auto owned = tools::wallet2::collect_owned_tokens(OWNER, [&](const nlohmann::json& params) {
    seen = params;
    return nlohmann::json{{"tokens", nlohmann::json::array()}, {"total_count", uint64_t{0}}};
  });

  EXPECT_TRUE(owned.empty());
  EXPECT_EQ(seen.at("owner"), OWNER);
  EXPECT_EQ(seen.at("include_info"), true);
  EXPECT_EQ(seen.at("offset"), 0u);
  EXPECT_EQ(seen.at("count"), tools::wallet2::TOKEN_LIST_PAGE_SIZE);
}

TEST(TokenListPaging, drops_tokens_of_another_owner)
{
  const auto owned = tools::wallet2::collect_owned_tokens(OWNER, [](const nlohmann::json&) {
    return nlohmann::json{{"tokens", {token(1), token(2, OTHER), token(3)}}, {"total_count", uint64_t{3}}};
  });

  ASSERT_EQ(owned.size(), 2u);
  EXPECT_EQ(owned[0].at("token_id"), "1");
  EXPECT_EQ(owned[1].at("token_id"), "3");
}

TEST(TokenListPaging, rejects_a_malformed_reply)
{
  const auto run = [](nlohmann::json reply) {
    return tools::wallet2::collect_owned_tokens(OWNER, [&](const nlohmann::json&) { return reply; });
  };

  // No `tokens` array: a daemon without include_info support.
  EXPECT_THROW(run({{"token_ids", nlohmann::json::array()}, {"total_count", uint64_t{0}}}), std::runtime_error);
  EXPECT_THROW(run({{"tokens", nlohmann::json::array()}}), std::runtime_error);
  EXPECT_THROW(run({{"tokens", {"not an object"}}, {"total_count", uint64_t{1}}}), std::runtime_error);
  EXPECT_THROW(run({{"tokens", {{{"token_id", "1"}}}}, {"total_count", uint64_t{1}}}), std::runtime_error);

  nlohmann::json oversized = nlohmann::json::array();
  for (uint64_t i = 0; i <= tools::wallet2::TOKEN_LIST_PAGE_SIZE; ++i)
    oversized.push_back(token(i));
  EXPECT_THROW(run({{"tokens", std::move(oversized)}, {"total_count", uint64_t{1}}}), std::runtime_error);
}

TEST(TokenListPaging, stops_on_an_empty_page)
{
  // total_count claims more, but the daemon has nothing left to give.
  uint64_t calls = 0;
  const auto owned = tools::wallet2::collect_owned_tokens(OWNER, [&](const nlohmann::json&) {
    ++calls;
    return nlohmann::json{{"tokens", nlohmann::json::array()}, {"total_count", uint64_t{50}}};
  });

  EXPECT_TRUE(owned.empty());
  EXPECT_EQ(calls, 1u);
}

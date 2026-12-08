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
  const auto parse = tools::wallet2::parse_unverified_token_info;
}

TEST(TokenDisplayInfo, daemon_reply_is_read_and_marked_unverified)
{
  const auto info = parse({{"decimal_point", uint64_t{6}}, {"ticker", "TKN"}, {"owner", "ignored"}});

  ASSERT_TRUE(info);
  EXPECT_EQ(info->decimal_point, 6);
  EXPECT_EQ(info->ticker, "TKN");
  EXPECT_FALSE(info->verified);
}

TEST(TokenDisplayInfo, ticker_is_optional)
{
  const auto missing = parse({{"decimal_point", uint64_t{0}}});
  ASSERT_TRUE(missing);
  EXPECT_EQ(missing->decimal_point, 0);
  EXPECT_TRUE(missing->ticker.empty());

  // A ticker of the wrong type is dropped, not thrown on.
  const auto wrong_type = parse({{"decimal_point", uint64_t{2}}, {"ticker", 7}});
  ASSERT_TRUE(wrong_type);
  EXPECT_TRUE(wrong_type->ticker.empty());
}

TEST(TokenDisplayInfo, reply_without_a_usable_decimal_point_is_refused)
{
  EXPECT_FALSE(parse(nlohmann::json::array()));
  EXPECT_FALSE(parse("not an object"));
  EXPECT_FALSE(parse({{"ticker", "TKN"}}));
  EXPECT_FALSE(parse({{"decimal_point", "6"}, {"ticker", "TKN"}}));
  EXPECT_FALSE(parse({{"decimal_point", -1}, {"ticker", "TKN"}}));
  // Does not fit the one byte a decimal point is stored in.
  EXPECT_FALSE(parse({{"decimal_point", uint64_t{256}}, {"ticker", "TKN"}}));
  EXPECT_TRUE(parse({{"decimal_point", uint64_t{255}}, {"ticker", "TKN"}}));
}

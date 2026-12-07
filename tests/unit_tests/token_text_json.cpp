// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// The daemon RPC reports the text fields of a token descriptor found in a
// transaction's extra data. Such a descriptor may never have been validated,
// so the fields can hold any bytes; bytes that are not valid UTF-8 must be
// reported as hex, because a JSON document holding them cannot be serialized.

#include "gtest/gtest.h"

#include <nlohmann/json.hpp>

#include "cryptonote_basic/token_descriptor.h"

using cryptonote::token_text_field_for_json;

TEST(TokenTextJson, valid_text_is_reported_as_text)
{
  EXPECT_EQ(token_text_field_for_json("ticker", "TEST"), std::make_pair(std::string{"ticker"}, std::string{"TEST"}));
  EXPECT_EQ(token_text_field_for_json("meta_info", ""), std::make_pair(std::string{"meta_info"}, std::string{}));

  const std::string multibyte = "caf\xC3\xA9 \xE2\x82\xAC"; // two- and three-byte sequences
  EXPECT_EQ(token_text_field_for_json("full_name", multibyte), std::make_pair(std::string{"full_name"}, multibyte));
}

TEST(TokenTextJson, invalid_utf8_is_reported_as_hex)
{
  const std::string_view bad[] = {
      std::string_view{"\xFF\xFE", 2},    // not a UTF-8 lead byte
      std::string_view{"AB\xC3", 3},      // truncated sequence
      std::string_view{"\xC0\x80", 2},    // overlong encoding
      std::string_view{"\xED\xA0\x80", 3} // UTF-16 surrogate
  };
  for (const auto value : bad)
  {
    const auto [key, reported] = token_text_field_for_json("ticker", value);
    EXPECT_EQ(key, "ticker_hex");
    EXPECT_EQ(reported.size(), value.size() * 2);
  }
  EXPECT_EQ(token_text_field_for_json("ticker", std::string_view{"AB\xC3", 3}).second, "4142c3");
}

// The reported pair always serializes; the raw bytes would not.
TEST(TokenTextJson, reported_field_serializes_where_raw_bytes_do_not)
{
  const std::string raw{"\xFF\xFE", 2};

  nlohmann::json unsafe;
  unsafe["ticker"] = raw;
  EXPECT_THROW(unsafe.dump(), nlohmann::json::exception);

  nlohmann::json safe;
  auto [key, value] = token_text_field_for_json("ticker", raw);
  safe[key] = value;
  EXPECT_NO_THROW(safe.dump());
  EXPECT_EQ(safe.dump(), R"({"ticker_hex":"fffe"})");
}

// Copyright (c) 2026, The Beldex Project
// All rights reserved.
#include "gtest/gtest.h"
#include "blockchain_db/lmdb/db_lmdb.h"
#include "random_path.h"

#include <limits>

using namespace cryptonote;

namespace
{
class TokenListPaged : public testing::Test
{
protected:
  fs::path path = random_tmp_file();
  BlockchainLMDB lmdb;
  // The LMDB overrides are private; production code reaches them through the
  // public BlockchainDB interface, so the tests do the same.
  BlockchainDB &db = lmdb;

  void SetUp() override { db.open(path, cryptonote::FAKECHAIN); }
  void TearDown() override
  {
    db.close();
    fs::remove_all(path);
  }

  static crypto::token_id make_id(unsigned char i)
  {
    crypto::token_id id{};
    id.data[0] = static_cast<char>(i + 1); // keep every id non-null
    return id;
  }

  void register_tokens(unsigned char n)
  {
    db.block_wtxn_start();
    for (unsigned char i = 0; i < n; ++i)
      db.set_token_history(make_id(i), "x");
    db.block_wtxn_stop();
  }
};

TEST_F(TokenListPaged, EmptyRegistry)
{
  uint64_t total_count = 123;
  EXPECT_TRUE(db.get_token_ids_paged(0, 10, total_count).empty());
  EXPECT_EQ(total_count, 0);
  EXPECT_TRUE(db.get_all_token_ids().empty());
}

TEST_F(TokenListPaged, PagesPartitionTheRegistry)
{
  register_tokens(5);

  const auto all = db.get_all_token_ids();
  ASSERT_EQ(all.size(), 5);

  std::vector<crypto::token_id> paged;
  for (uint64_t offset = 0;; offset += 2)
  {
    uint64_t total_count = 0;
    const auto page = db.get_token_ids_paged(offset, 2, total_count);
    EXPECT_EQ(total_count, 5);
    EXPECT_LE(page.size(), 2);
    paged.insert(paged.end(), page.begin(), page.end());
    if (page.size() < 2)
      break;
  }

  ASSERT_EQ(paged.size(), all.size());
  for (size_t i = 0; i < all.size(); ++i)
    EXPECT_EQ(memcmp(paged[i].data, all[i].data, sizeof(all[i].data)), 0) << "page order differs at " << i;
}

TEST_F(TokenListPaged, OffsetPastEndAndZeroCount)
{
  register_tokens(3);

  uint64_t total_count = 0;
  EXPECT_TRUE(db.get_token_ids_paged(3, 10, total_count).empty());
  EXPECT_EQ(total_count, 3);
  EXPECT_TRUE(db.get_token_ids_paged(1000, 10, total_count).empty());
  EXPECT_EQ(total_count, 3);
  EXPECT_TRUE(db.get_token_ids_paged(0, 0, total_count).empty());
  EXPECT_EQ(total_count, 3);
}

TEST_F(TokenListPaged, HugeCountDoesNotOverflow)
{
  register_tokens(4);

  // offset + count would wrap uint64_t; the page must still be everything
  // past the offset, not empty and not an allocation of `count` entries.
  uint64_t total_count = 0;
  const auto page = db.get_token_ids_paged(1, std::numeric_limits<uint64_t>::max(), total_count);
  EXPECT_EQ(total_count, 4);
  EXPECT_EQ(page.size(), 3);
}

} // anonymous namespace

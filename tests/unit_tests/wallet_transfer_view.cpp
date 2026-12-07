// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// A transfer view reports the token id of the payment it was built from. A BDX
// payment must be reported as BDX even when the same transaction also pays a
// token to this wallet, with any amount.

#include "gtest/gtest.h"

#include "wallet_accessor_test.h"
#include "common/hex.h"

namespace
{
  class WalletTransferView : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);

      txid = crypto::rand<crypto::hash>();
      token = crypto::rand<crypto::token_id>();

      // The wallet owns a token output of `amount` units in this transaction.
      wallet::transfer_details td{};
      td.m_txid = txid;
      td.m_amount = amount;
      td.m_token_id = token;
      wallet_accessor_test::add_transfer(w, td);
    }

    tools::wallet2::payment_details payment(uint64_t amt, const crypto::token_id& tid) const
    {
      tools::wallet2::payment_details pd{};
      pd.m_tx_hash = txid;
      pd.m_amount = amt;
      pd.m_type = wallet::pay_type::in;
      pd.m_token_id = tid;
      return pd;
    }

    static constexpr uint64_t amount = 1000;
    tools::wallet2 w{cryptonote::network_type::TESTNET, 1, true};
    crypto::hash txid;
    crypto::token_id token;
  };

  TEST_F(WalletTransferView, confirmed_bdx_payment_with_same_amount_as_token_output_stays_bdx)
  {
    const auto view = w.make_transfer_view(txid, crypto::null_hash, payment(amount, crypto::null_tid));
    EXPECT_TRUE(view.token_id.empty());
    EXPECT_EQ(view.amount, amount);
  }

  TEST_F(WalletTransferView, pool_bdx_payment_beside_token_output_stays_bdx)
  {
    tools::wallet2::pool_payment_details ppd{};
    ppd.m_pd = payment(amount + 5, crypto::null_tid);
    EXPECT_TRUE(w.make_transfer_view(crypto::null_hash, ppd).token_id.empty());

    ppd.m_pd = payment(amount, crypto::null_tid);
    EXPECT_TRUE(w.make_transfer_view(crypto::null_hash, ppd).token_id.empty());
  }

  TEST_F(WalletTransferView, token_payment_reports_its_own_token_id)
  {
    const auto view = w.make_transfer_view(txid, crypto::null_hash, payment(amount, token));
    EXPECT_EQ(view.token_id, tools::type_to_hex(token));

    tools::wallet2::pool_payment_details ppd{};
    ppd.m_pd = payment(amount, token);
    EXPECT_EQ(w.make_transfer_view(crypto::null_hash, ppd).token_id, tools::type_to_hex(token));
  }
}

// What a set of pending transactions sends is totalled per asset: token
// amounts are never added to the BDX total or to each other.
TEST(WalletPendingAmounts, totals_are_split_by_asset)
{
  const auto token_a = crypto::rand<crypto::token_id>();
  const auto token_b = crypto::rand<crypto::token_id>();

  const auto dest = [](uint64_t amount, const crypto::token_id& tid) {
    cryptonote::tx_destination_entry d{};
    d.amount = amount;
    d.token_id = tid;
    return d;
  };

  std::vector<tools::wallet2::pending_tx> ptxs(2);
  ptxs[0].dests = {dest(7, crypto::null_tid), dest(1000, token_a), dest(40, token_b)};
  ptxs[1].dests = {dest(3, crypto::null_tid), dest(500, token_a)};
  ptxs[1].change_dts = dest(999, crypto::null_tid); // change is not something sent

  uint64_t native = 123;
  std::map<crypto::token_id, uint64_t> tokens{{token_b, 1}};
  tools::wallet2::get_pending_amounts_by_asset(ptxs, native, tokens);

  EXPECT_EQ(native, 10u);
  ASSERT_EQ(tokens.size(), 2u);
  EXPECT_EQ(tokens[token_a], 1500u);
  EXPECT_EQ(tokens[token_b], 40u);
}

TEST(WalletPendingAmounts, bdx_only_transaction_has_no_token_totals)
{
  std::vector<tools::wallet2::pending_tx> ptxs(1);
  cryptonote::tx_destination_entry d{};
  d.amount = 25;
  ptxs[0].dests = {d};

  uint64_t native = 0;
  std::map<crypto::token_id, uint64_t> tokens;
  tools::wallet2::get_pending_amounts_by_asset(ptxs, native, tokens);

  EXPECT_EQ(native, 25u);
  EXPECT_TRUE(tokens.empty());
}

// "Subtract the fee from this destination" only makes sense for a BDX
// destination: the fee is BDX and must never be taken out of a token amount.
namespace
{
  cryptonote::tx_destination_entry fee_test_dest(uint64_t amount, const crypto::token_id& tid)
  {
    cryptonote::tx_destination_entry d{};
    d.amount = amount;
    d.token_id = tid;
    return d;
  }
}

TEST(WalletSubtractFee, bdx_destinations_are_accepted)
{
  const auto token = crypto::rand<crypto::token_id>();
  const std::vector<cryptonote::tx_destination_entry> dsts{
      fee_test_dest(5, crypto::null_tid), fee_test_dest(1000, token), fee_test_dest(7, crypto::null_tid)};

  EXPECT_NO_THROW(tools::wallet2::check_fee_subtractable_destinations(dsts, {}));
  EXPECT_NO_THROW(tools::wallet2::check_fee_subtractable_destinations(dsts, {0}));
  EXPECT_NO_THROW(tools::wallet2::check_fee_subtractable_destinations(dsts, {0, 2}));
}

TEST(WalletSubtractFee, token_destination_is_refused)
{
  const auto token = crypto::rand<crypto::token_id>();
  const std::vector<cryptonote::tx_destination_entry> dsts{
      fee_test_dest(5, crypto::null_tid), fee_test_dest(1000, token)};

  EXPECT_THROW(tools::wallet2::check_fee_subtractable_destinations(dsts, {1}),
      tools::error::subtract_fee_from_token_dest);
  // "all" on a mixed transfer names the token destination too
  EXPECT_THROW(tools::wallet2::check_fee_subtractable_destinations(dsts, {0, 1}),
      tools::error::subtract_fee_from_token_dest);
}

TEST(WalletSubtractFee, bad_index_is_refused)
{
  const std::vector<cryptonote::tx_destination_entry> dsts{fee_test_dest(5, crypto::null_tid)};
  EXPECT_THROW(tools::wallet2::check_fee_subtractable_destinations(dsts, {1}),
      tools::error::subtract_fee_from_bad_index);
}

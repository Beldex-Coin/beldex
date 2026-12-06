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

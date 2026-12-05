// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// The wallet scans a transaction once per tx public key and reuses one scan
// record per output across those passes. An output that is ours but does not
// decode is skipped and marks its record as an error; that mark must not
// survive into the next pass, where it would abort the whole refresh.

#include "gtest/gtest.h"

#include "wallet/wallet2.h"

// wallet2 declares this class a friend so tests can reach its private helpers.
class wallet_accessor_test
{
public:
  static void check_once(const tools::wallet2& w, const cryptonote::tx_out& o, const crypto::key_derivation& derivation,
      tools::wallet2::tx_scan_info_t& info, bool& already_seen)
  {
    w.check_acc_out_precomp_once(o, derivation, {}, 0, nullptr, info, already_seen);
  }
};

namespace
{
  class WalletScanError : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);

      crypto::public_key out_key, tx_pub;
      crypto::secret_key ignored;
      crypto::generate_keys(out_key, ignored);
      out.amount = 0;
      out.target = cryptonote::txout_to_key{out_key};

      crypto::generate_keys(tx_pub, ignored);
      ASSERT_TRUE(crypto::generate_key_derivation(tx_pub, w.get_account().get_keys().m_view_secret_key, derivation));
    }

    tools::wallet2 w{cryptonote::network_type::TESTNET, 1, true};
    cryptonote::tx_out out;
    crypto::key_derivation derivation;
  };

  // An output found on an earlier pass whose decode failed: the next pass must
  // see a clean record, not the earlier failure.
  TEST_F(WalletScanError, already_seen_output_does_not_carry_error_into_next_pass)
  {
    tools::wallet2::tx_scan_info_t info;
    info.error = true;
    bool already_seen = true;

    wallet_accessor_test::check_once(w, out, derivation, info, already_seen);

    EXPECT_FALSE(info.error);
    EXPECT_FALSE(info.received);
    EXPECT_TRUE(already_seen);
  }

  // An output that is not ours is reported as not received, with no error.
  TEST_F(WalletScanError, foreign_output_is_not_an_error)
  {
    tools::wallet2::tx_scan_info_t info;
    bool already_seen = false;

    wallet_accessor_test::check_once(w, out, derivation, info, already_seen);

    EXPECT_FALSE(info.error);
    EXPECT_FALSE(info.received);
    EXPECT_FALSE(already_seen);
  }

  // A genuinely malformed output type is still reported on the pass that meets it.
  TEST_F(WalletScanError, unknown_output_type_is_still_an_error)
  {
    cryptonote::tx_out bad;
    bad.amount = 0;
    bad.target = cryptonote::txout_to_script{};

    tools::wallet2::tx_scan_info_t info;
    info.error = false;
    bool already_seen = false;

    wallet_accessor_test::check_once(w, bad, derivation, info, already_seen);

    EXPECT_TRUE(info.error);
  }
}

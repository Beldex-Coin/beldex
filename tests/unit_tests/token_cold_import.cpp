// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// A cold wallet learns its outputs from a file written by the online wallet,
// which may be compromised. For a token output the token id, token mask,
// amount and amount mask all follow from the wallet's own keys and the output,
// so import_outputs recomputes them and refuses a record that says otherwise.

#include "gtest/gtest.h"

#include "wallet/wallet2.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "ringct/rctOps.h"

namespace
{
  using wallet::transfer_details;

  class TokenColdImport : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);
      token_id = rct::rct2tid(rct::scalarmultBase(rct::d2h(29)));
    }

    // An output record for a token output paying `amount` of `token_id` to
    // this wallet's main address, built the way a sender builds it.
    transfer_details token_record(uint64_t amount) const
    {
      const auto& address = w.get_account().get_keys().m_account_address;
      const size_t index = 0;

      crypto::public_key tx_pub;
      crypto::secret_key tx_sec;
      crypto::generate_keys(tx_pub, tx_sec);
      crypto::key_derivation derivation;
      EXPECT_TRUE(crypto::generate_key_derivation(address.m_view_public_key, tx_sec, derivation));

      cryptonote::tx_out_zyphora out{};
      EXPECT_TRUE(crypto::derive_public_key(derivation, index, address.m_spend_public_key, out.stealth_address));
      const rct::key r = cryptonote::zyphora_derivation_to_scalar(derivation, index, "token_blind");
      rct::key blinded;
      rct::addKeys(blinded, rct::tid2rct(token_id), rct::scalarmultX(r));
      out.blinded_token_id = rct::rct2tid(blinded);
      const rct::key mask = cryptonote::zyphora_derivation_to_scalar(derivation, index, "amount_mask");
      out.amount_commitment = rct::rct2pk(rct::commitToken(mask, blinded, amount));
      uint64_t enc_mask_64;
      memcpy(&enc_mask_64, cryptonote::zyphora_derivation_to_scalar(derivation, index, "enc_amount").bytes, sizeof(enc_mask_64));
      out.encrypted_amount = amount ^ enc_mask_64;

      transfer_details td{};
      td.m_tx.version = cryptonote::txversion::v4_tx_types;
      cryptonote::add_tx_extra<cryptonote::tx_extra_pub_key>(td.m_tx.extra, tx_pub);
      td.m_tx.vout.push_back(cryptonote::tx_out{0, out});
      td.m_txid = crypto::rand<crypto::hash>();
      td.m_internal_output_index = index;
      td.m_pk_index = 0;
      td.m_rct = true;
      td.m_amount = amount;
      td.m_mask = mask;
      td.m_token_id = token_id;
      td.m_token_mask = r;
      td.m_subaddr_index = {0, 0};
      return td;
    }

    size_t import(const transfer_details& td, size_t offset = 0)
    {
      return w.import_outputs({offset, {td}});
    }

    tools::wallet2 w{cryptonote::network_type::TESTNET, 1, true};
    crypto::token_id token_id;
  };

  TEST_F(TokenColdImport, honest_token_record_is_imported)
  {
    const auto td = token_record(1000);
    EXPECT_EQ(import(td), 1u);
    ASSERT_EQ(w.get_num_transfer_details(), 1u);

    tools::wallet2::transfer_container stored;
    w.get_transfers(stored);
    EXPECT_EQ(stored[0].m_token_id, token_id);
    EXPECT_EQ(stored[0].m_amount, 1000u);
    EXPECT_TRUE(stored[0].m_key_image_known);
  }

  TEST_F(TokenColdImport, record_with_another_token_id_is_refused)
  {
    auto td = token_record(1000);
    td.m_token_id = rct::rct2tid(rct::scalarmultBase(rct::d2h(31)));
    EXPECT_ANY_THROW(import(td));
    EXPECT_EQ(w.get_num_transfer_details(), 0u);
  }

  TEST_F(TokenColdImport, record_with_another_amount_or_mask_is_refused)
  {
    auto td = token_record(1000);
    td.m_amount = 1;
    EXPECT_ANY_THROW(import(td));

    td = token_record(1000);
    td.m_token_mask = rct::skGen();
    EXPECT_ANY_THROW(import(td));

    td = token_record(1000);
    td.m_mask = rct::skGen();
    EXPECT_ANY_THROW(import(td));

    EXPECT_EQ(w.get_num_transfer_details(), 0u);
  }

  TEST_F(TokenColdImport, token_output_labelled_as_native_is_refused)
  {
    auto td = token_record(1000);
    td.m_token_id = crypto::null_tid;
    EXPECT_ANY_THROW(import(td));
    EXPECT_EQ(w.get_num_transfer_details(), 0u);
  }

  TEST_F(TokenColdImport, native_output_labelled_as_token_is_refused)
  {
    auto td = token_record(1000);
    const auto stealth = var::get<cryptonote::tx_out_zyphora>(td.m_tx.vout[0].target).stealth_address;
    td.m_tx.vout[0].target = cryptonote::txout_to_key{stealth};
    EXPECT_ANY_THROW(import(td));

    // The same output labelled native is an ordinary BDX record and is accepted.
    td.m_token_id = crypto::null_tid;
    EXPECT_EQ(import(td), 1u);
  }

  // A record already imported is copied again on a later import; the second
  // copy is checked as well.
  TEST_F(TokenColdImport, re_import_with_changed_token_id_is_refused)
  {
    auto td = token_record(1000);
    ASSERT_EQ(import(td), 1u);

    tools::wallet2::transfer_container stored;
    w.get_transfers(stored);
    auto again = stored[0];
    again.m_token_id = rct::rct2tid(rct::scalarmultBase(rct::d2h(31)));
    EXPECT_ANY_THROW(import(again));

    w.get_transfers(stored);
    EXPECT_EQ(stored[0].m_token_id, token_id);
  }

  // One bad record in a file leaves the wallet as it was.
  TEST_F(TokenColdImport, one_bad_record_imports_nothing)
  {
    const auto good = token_record(1000);
    auto bad = token_record(500);
    bad.m_amount = 5000;
    EXPECT_ANY_THROW(w.import_outputs({0, {good, bad}}));
    EXPECT_EQ(w.get_num_transfer_details(), 0u);
  }
}

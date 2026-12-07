// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// A transaction's id can be rebuilt without its prunable data, from the prefix,
// the signature base and the hash of the prunable part. The signature base
// holds one entry per BDX output only: token outputs carry their own
// commitments. The rebuilt id must therefore size the base by the BDX output
// count, or it fails for every transaction with a token output.

#include "gtest/gtest.h"

#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "serialization/binary_archive.h"
#include "ringct/rctOps.h"

namespace
{
  // A transaction shaped like a real one: one input, `native` BDX outputs and
  // `tokens` token outputs, with one signature-base entry per BDX output.
  cryptonote::transaction make_tx(size_t native, size_t tokens)
  {
    cryptonote::transaction tx{};
    tx.version = cryptonote::txversion::v4_tx_types;
    tx.type = cryptonote::txtype::standard;

    cryptonote::txin_to_key in{};
    in.key_offsets = {1, 2, 3};
    in.k_image = crypto::rand<crypto::key_image>();
    tx.vin.push_back(in);

    for (size_t i = 0; i < native; ++i)
      tx.vout.push_back(cryptonote::tx_out{0, cryptonote::txout_to_key{crypto::rand<crypto::public_key>()}});
    for (size_t i = 0; i < tokens; ++i)
    {
      cryptonote::tx_out_zyphora out{};
      out.stealth_address = crypto::rand<crypto::public_key>();
      tx.vout.push_back(cryptonote::tx_out{0, out});
    }

    tx.output_unlock_times.assign(tx.vout.size(), 0);

    tx.rct_signatures.type = rct::RCTType::CLSAG;
    tx.rct_signatures.txnFee = 1000;
    tx.rct_signatures.ecdhInfo.resize(native);
    tx.rct_signatures.outPk.resize(native);
    for (auto& pk : tx.rct_signatures.outPk)
      pk.mask = rct::pkGen();
    return tx;
  }

  // The id as the three-part scheme defines it, built here step by step.
  crypto::hash expected_pruned_hash(cryptonote::transaction tx, size_t native, const crypto::hash& prunable_hash)
  {
    crypto::hash hashes[3];
    cryptonote::get_transaction_prefix_hash(tx, hashes[0]);
    serialization::binary_string_archiver ba;
    tx.rct_signatures.serialize_rctsig_base(ba, tx.vin.size(), native);
    cryptonote::get_blob_hash(ba.str(), hashes[1]);
    hashes[2] = prunable_hash;
    return crypto::cn_fast_hash(hashes, sizeof(hashes));
  }
}

TEST(TokenPrunedHash, bdx_only_transaction)
{
  const auto tx = make_tx(2, 0);
  const auto ph = crypto::rand<crypto::hash>();
  crypto::hash h{};
  ASSERT_NO_THROW(h = cryptonote::get_pruned_transaction_hash(tx, ph));
  EXPECT_EQ(h, expected_pruned_hash(tx, 2, ph));
}

TEST(TokenPrunedHash, transaction_with_a_token_output)
{
  const auto tx = make_tx(1, 1);
  const auto ph = crypto::rand<crypto::hash>();
  crypto::hash h{};
  ASSERT_NO_THROW(h = cryptonote::get_pruned_transaction_hash(tx, ph));
  EXPECT_EQ(h, expected_pruned_hash(tx, 1, ph));
}

TEST(TokenPrunedHash, transaction_with_only_token_outputs_besides_change)
{
  const auto tx = make_tx(1, 3);
  const auto ph = crypto::rand<crypto::hash>();
  crypto::hash h{};
  ASSERT_NO_THROW(h = cryptonote::get_pruned_transaction_hash(tx, ph));
  EXPECT_EQ(h, expected_pruned_hash(tx, 1, ph));
}

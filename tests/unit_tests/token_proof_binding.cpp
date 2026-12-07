// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// The token proofs of a transaction are part of its hash, and some of them can
// be rebuilt by whoever receives the outputs. They are therefore put under a
// signature that needs a key the recipient does not have: every ZY_sig signs
// rct::get_hf22_token_sig_message, and the token ownership proof signs
// rct::get_hf22_token_ownership_message. These tests cover the two messages
// and the ZY_sig's dependence on the proofs.

#include "gtest/gtest.h"

#include "ringct/rctSigs.h"
#include "ringct/rctOps.h"

namespace
{
  std::vector<rct::token_proof_v> sample_proofs()
  {
    rct::zy_balance_proof balance{};
    balance.P = rct::pkGen();
    rct::token_operation_proof op{};
    op.flags = 1;
    rct::token_operation_ownership_proof owner{};
    owner.sig.c = rct::skGen();
    owner.sig.y = rct::skGen();
    return {balance, op, owner};
  }

  TEST(TokenProofBinding, sig_message_covers_every_proof)
  {
    const rct::key base = rct::skGen();
    const auto proofs = sample_proofs();
    const rct::key msg = rct::get_hf22_token_sig_message(base, proofs);

    EXPECT_EQ(msg, rct::get_hf22_token_sig_message(base, proofs));
    EXPECT_NE(msg, base);
    EXPECT_NE(msg, rct::get_hf22_token_sig_message(rct::skGen(), proofs));
    EXPECT_NE(msg, rct::get_hf22_token_sig_message(base, {}));

    for (size_t i = 0; i < proofs.size(); ++i)
    {
      SCOPED_TRACE(i);
      auto changed = proofs;
      if (auto* b = std::get_if<rct::zy_balance_proof>(&changed[i])) b->P = rct::pkGen();
      else if (auto* o = std::get_if<rct::token_operation_proof>(&changed[i])) o->composition_proof.y0 = rct::skGen();
      else if (auto* w = std::get_if<rct::token_operation_ownership_proof>(&changed[i])) w->sig.y = rct::skGen();
      EXPECT_NE(msg, rct::get_hf22_token_sig_message(base, changed));

      auto removed = proofs;
      removed.erase(removed.begin() + i);
      EXPECT_NE(msg, rct::get_hf22_token_sig_message(base, removed));
    }
  }

  TEST(TokenProofBinding, ownership_message_covers_every_other_proof)
  {
    const rct::key base = rct::skGen();
    const auto proofs = sample_proofs();
    const rct::key msg = rct::get_hf22_token_ownership_message(base, proofs);

    EXPECT_NE(msg, base);
    EXPECT_NE(msg, rct::get_hf22_token_ownership_message(rct::skGen(), proofs));
    // Not the message the ZY_sigs sign, even over the same proofs.
    EXPECT_NE(msg, rct::get_hf22_token_sig_message(base, proofs));

    // The ownership proof is the signature over this message, so it is left out:
    // the message is the same before and after it is attached.
    auto without_owner = proofs;
    without_owner.pop_back();
    EXPECT_EQ(msg, rct::get_hf22_token_ownership_message(base, without_owner));
    auto other_owner_sig = proofs;
    std::get<rct::token_operation_ownership_proof>(other_owner_sig.back()).sig.y = rct::skGen();
    EXPECT_EQ(msg, rct::get_hf22_token_ownership_message(base, other_owner_sig));

    // Every other proof is covered.
    auto changed = proofs;
    std::get<rct::zy_balance_proof>(changed[0]).P = rct::pkGen();
    EXPECT_NE(msg, rct::get_hf22_token_ownership_message(base, changed));
    changed = proofs;
    std::get<rct::token_operation_proof>(changed[1]).composition_proof.y0 = rct::skGen();
    EXPECT_NE(msg, rct::get_hf22_token_ownership_message(base, changed));
    changed = proofs;
    changed.erase(changed.begin());
    EXPECT_NE(msg, rct::get_hf22_token_ownership_message(base, changed));
  }

  // A ZY_sig made for one set of proofs does not verify once a proof is changed.
  TEST(TokenProofBinding, zy_sig_is_invalid_for_different_proofs)
  {
    constexpr size_t ring_size = 4, real = 2;
    const rct::key spend = rct::skGen(), amount_diff = rct::skGen(), token_diff = rct::skGen();
    const rct::key pseudo_A = rct::pkGen(), pseudo_T = rct::pkGen();

    rct::keyV P(ring_size), A(ring_size), T(ring_size);
    for (size_t i = 0; i < ring_size; ++i)
    {
      P[i] = rct::pkGen();
      A[i] = rct::pkGen();
      T[i] = rct::pkGen();
    }
    P[real] = rct::scalarmultBase(spend);
    rct::addKeys(A[real], pseudo_A, rct::scalarmultBase(amount_diff));
    rct::addKeys(T[real], pseudo_T, rct::scalarmultX(token_diff));

    const rct::key proof_message = rct::skGen();
    const auto proofs = sample_proofs();
    const rct::key message = rct::get_hf22_token_sig_message(proof_message, proofs);

    rct::ZY_sig sig;
    ASSERT_NO_THROW(sig = rct::genZYSig(message, P, A, T, spend, amount_diff, token_diff, pseudo_A, pseudo_T, real));
    EXPECT_TRUE(rct::verZYSig(message, sig, P, A, T, pseudo_A, pseudo_T));

    // Signed over the proof message alone (the rule before this binding).
    EXPECT_FALSE(rct::verZYSig(proof_message, sig, P, A, T, pseudo_A, pseudo_T));

    auto changed = proofs;
    std::get<rct::zy_balance_proof>(changed[0]).P = rct::pkGen();
    EXPECT_FALSE(rct::verZYSig(rct::get_hf22_token_sig_message(proof_message, changed), sig, P, A, T, pseudo_A, pseudo_T));
  }
}

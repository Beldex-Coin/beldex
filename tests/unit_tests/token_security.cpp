// Copyright (c) 2026, The Beldex Project
#include <functional>

#include "gtest/gtest.h"
#include "common/hex.h"
#include <algorithm>
#include "blockchain_db/lmdb/db_lmdb.h"
#include "cryptonote_core/token_history_utils.h"
#include "serialization/binary_utils.h"
#include "serialization/string.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/token_descriptor.h"
#include "cryptonote_basic/token_descriptor_operation_utils.h"
#include "cryptonote_basic/token_descriptor.h"
#include "ringct/rctSigs.h"
#include "ringct/rctOps.h"
#include "ringct/bulletproofs_plus.h"
#include "crypto/token_proofs.h"
#include "device/device.hpp"
#include "random_path.h"

namespace {
using namespace cryptonote;
using operation = token_descriptor_operation_type;
const operation operations[] = {operation::register_token, operation::mint_token,
    operation::update_token, operation::burn_token};
const txtype types[] = {txtype::register_privacy_token, txtype::mint_token,
    txtype::update_token, txtype::burn_token};

class TokenSecurity : public testing::Test
{
protected:
  fs::path path = random_tmp_file();
  BlockchainLMDB db;
  tx_extra_token_descriptor_operation registration{};
  crypto::token_id id{};
  const rct::key owner_secret = rct::d2h(13), mask = rct::d2h(7);

  void SetUp() override
  {
    db.open(path, FAKECHAIN);
    registration.operation_type = operation::register_token;
    registration.fields = token_field_descriptor;
    registration.descriptor.ticker = "TEST";
    registration.descriptor.full_name = "Test token";
    registration.descriptor.current_supply = 100;
    registration.descriptor.total_max_supply = 1000;
    registration.descriptor.owner = rct::rct2pk(rct::scalarmultBase(owner_secret));
    id = get_or_calculate_token_id(registration);
    db_wtxn_guard guard(&db);
    token_consensus_state seed{};
    std::string seed_reason;
    ASSERT_TRUE(apply_token_operation_to_state(id, registration, seed, seed_reason)) << seed_reason;
    static_cast<BlockchainDB&>(db).set_token_history(id, serialization::dump_binary(seed));
    guard.stop();
  }
  void TearDown() override
  {
    db.close();
    fs::remove_all(path);
  }

  // These are valid inputs to the token-state validator, not fully signed
  // spend transactions. Ring signatures/range proofs are tested separately.
  transaction make_tx(size_t kind, bool duplicate = false, bool zy_input = true,
                      bool wrong_output_commitment = false,
                      const std::function<void(transaction&)>& mutate_before_proofs = {},
                      const rct::key* ownership_secret = nullptr)
  {
    transaction tx{};
    tx.version = txversion::v4_tx_types;
    tx.type = types[kind];
    auto op = registration;
    op.operation_type = operations[kind];
    if (kind == 0)
      op.descriptor.ticker = "NEW";
    else
    {
      op.token_id = id;
      op.fields |= token_field_token_id;
    }
    if (kind == 1 || kind == 3)
    {
      op.fields = token_field_token_id | token_field_amount;
      op.amount = 10;
    }
    if (kind == 3)
    {
      if (zy_input) tx.vin.emplace_back(txin_zy_input{});
      else tx.vin.emplace_back(txin_to_key{});
    }
    if (kind != 2)
    {
      const auto tid = get_or_calculate_token_id(op);
      const auto amount = kind == 0 ? op.descriptor.current_supply : op.amount;
      rct::key commitment;
      rct::addKeys(commitment, rct::scalarmultKey(rct::tid2rct(tid), rct::d2h(amount)),
                   rct::scalarmultBase(mask));
      op.fields |= token_field_amount_commitment;
      op.amount_commitment = rct::rct2pk(commitment);
      if (kind != 3)
      {
        for (size_t i = 0; i < MIN_TOKEN_MINT_OUTPUTS; ++i)
        {
          tx_out_zyphora out{};
          out.amount_commitment = rct::rct2pk(i == 0 && !wrong_output_commitment ? commitment : rct::identity());
          out.blinded_token_id = tid;
          tx.vout.push_back(tx_out{0, out});
        }
      }
    }
    if (!add_token_descriptor_operation_to_tx_extra(tx.extra, op) ||
        (duplicate && !add_token_descriptor_operation_to_tx_extra(tx.extra, op)))
      throw std::runtime_error("Cannot encode test operation");
    tx.output_unlock_times.resize(tx.vout.size());
    if (mutate_before_proofs)
      mutate_before_proofs(tx);
    crypto::hash prefix;
    get_transaction_prefix_hash(tx, prefix);
    const auto msg = rct::hash2rct(prefix);
    if (kind != 2)
    {
      rct::token_operation_proof proof{};
      proof.flags = 1;
      if (!crypto::generate_linear_composition_proof(msg, rct::scalarmultBase(mask),
              mask, rct::zero(), proof.composition_proof))
        throw std::runtime_error("Cannot generate composition proof");
      tx.token_proofs.emplace_back(proof);
    }
    if (kind == 0 || kind == 1 || kind == 2)
    {
      const rct::key& secret = ownership_secret ? *ownership_secret : owner_secret;
      rct::token_operation_ownership_proof proof{};
      // The owner signs the prefix hash together with the other token proofs.
      const auto owner_msg = rct::get_hf22_token_ownership_message(msg, tx.token_proofs);
      if (!crypto::generate_schnorr_sig(owner_msg, rct::scalarmultBase(secret), secret, proof.sig))
        throw std::runtime_error("Cannot generate ownership proof");
      tx.token_proofs.emplace_back(proof);
    }
    return tx;
  }
  // What rct::verTokenProofs needs besides the transaction.
  struct emission
  {
    transaction tx;
    rct::ctkeyM rings;
    std::vector<rct::keyV> token_id_rings;
  };
  // A register (kind 0) or mint (kind 1) of `declared` tokens that creates the
  // token outputs `outs` and, when input_amount > 0, also spends one token
  // input of that amount. It carries everything rct::verTokenProofs reads up
  // to and including the balance proof: the token input signature, the
  // surjection proof, the balance proof and the token operation proofs. The
  // proofs are built with the true openings, so the balance proof verifies
  // exactly when outs == input_amount + declared. There is no token range
  // proof: a tx that passes the balance step is refused at the next one (see
  // passed_balance_step).
  emission make_emission(size_t kind, uint64_t input_amount, uint64_t declared,
                         const std::vector<uint64_t>& outs, bool with_balance_proof = true,
                         const std::function<void(transaction&)>& mutate_before_proofs = {})
  {
    const auto add = [](rct::key& acc, const rct::key& v) { sc_add(acc.bytes, acc.bytes, v.bytes); };
    const auto sub = [](rct::key& acc, const rct::key& v) { sc_sub(acc.bytes, acc.bytes, v.bytes); };
    const auto times = [](const rct::key& a, uint64_t n) {
      rct::key r;
      sc_mul(r.bytes, a.bytes, rct::d2h(n).bytes);
      return r;
    };
    // token id + blind*X: how an output or input hides which token it holds.
    const auto blinded = [](const rct::key& token, const rct::key& blind) {
      return rct::addKeys(token, rct::scalarmultX(blind));
    };

    emission e;
    auto& tx = e.tx;
    tx.version = txversion::v4_tx_types;
    tx.type = types[kind];
    auto op = registration;
    op.operation_type = operations[kind];
    if (kind == 0)
    {
      op.descriptor.ticker = "NEW";
      op.descriptor.current_supply = declared;
    }
    else
    {
      op.token_id = id;
      op.fields = token_field_token_id | token_field_amount;
      op.amount = declared;
    }
    const rct::key tid = rct::tid2rct(get_or_calculate_token_id(op));

    // Openings of the balance statement over G and X.
    rct::key mask_delta = rct::zero(), secret_x = rct::zero();

    // The token input, with a ring of one.
    rct::key spend, amount_diff, token_diff, pseudo_A = rct::identity(), pseudo_T = rct::identity();
    if (input_amount > 0)
    {
      spend = rct::skGen();
      amount_diff = rct::skGen();
      token_diff = rct::skGen();
      const rct::key in_blind = rct::skGen(), in_mask = rct::skGen();
      const rct::key P = rct::scalarmultBase(spend);
      const rct::key T = blinded(tid, in_blind);
      const rct::key A = rct::commitToken(in_mask, T, input_amount);
      rct::subKeys(pseudo_A, A, rct::scalarmultBase(amount_diff));
      rct::subKeys(pseudo_T, T, rct::scalarmultX(token_diff));

      txin_zy_input in{};
      in.key_offsets = {0};
      crypto::generate_key_image(rct::rct2pk(P), rct::rct2sk(spend), in.k_image);
      tx.vin.emplace_back(in);
      e.rings = {{rct::ctkey{P, A}}};
      e.token_id_rings = {{T}};

      add(mask_delta, in_mask);
      sub(mask_delta, amount_diff);
      add(secret_x, times(in_blind, input_amount));
    }

    // The token outputs.
    rct::keyV out_blinds;
    rct::key sum_out = rct::identity();
    for (const uint64_t amount : outs)
    {
      const rct::key blind = rct::skGen(), out_mask = rct::skGen();
      const rct::key T = blinded(tid, blind);
      tx_out_zyphora out{};
      out.stealth_address = rct::rct2pk(rct::pkGen());
      out.blinded_token_id = rct::rct2tid(T);
      out.amount_commitment = rct::rct2pk(rct::commitToken(out_mask, T, amount));
      tx.vout.push_back(tx_out{0, out});
      out_blinds.push_back(blind);
      rct::addKeys(sum_out, sum_out, rct::pk2rct(out.amount_commitment));

      sub(mask_delta, out_mask);
      sub(secret_x, times(blind, amount));
    }

    // The declared amount: C = declared*token_id + g*G + x*X.
    const rct::key g = rct::skGen(), x = rct::skGen();
    const rct::key C_blinding = rct::addKeys(rct::scalarmultBase(g), rct::scalarmultX(x));
    const rct::key C = rct::addKeys(rct::scalarmultKey(tid, rct::d2h(declared)), C_blinding);
    op.fields |= token_field_amount_commitment;
    op.amount_commitment = rct::rct2pk(C);
    add(mask_delta, g);
    add(secret_x, x);

    if (!add_token_descriptor_operation_to_tx_extra(tx.extra, op))
      throw std::runtime_error("Cannot encode test operation");
    tx.output_unlock_times.resize(tx.vout.size());
    // Enough of the native signature for the proof message to be computed.
    tx.rct_signatures.type = rct::RCTType::CLSAG;
    tx.rct_signatures.mixRing.assign(1, rct::ctkeyV(1));
    if (mutate_before_proofs)
      mutate_before_proofs(tx);

    crypto::hash prefix;
    get_transaction_prefix_hash(tx, prefix);
    const rct::key proof_message = rct::get_hf22_token_proof_message(tx, e.rings, hw::get_device("default"));

    // Surjection proof: every output holds the minted token (last ring member).
    {
      rct::keyV ring;
      if (input_amount > 0)
        ring.push_back(pseudo_T);
      ring.push_back(tid);
      rct::zy_token_surjection_proof surjection{};
      for (size_t j = 0; j < tx.vout.size(); ++j)
      {
        const auto& out = std::get<tx_out_zyphora>(tx.vout[j].target);
        crypto::BGE_proof_s bge{};
        if (!crypto::generate_BGE_proof(proof_message, ring, rct::tid2rct(out.blinded_token_id),
                out_blinds[j], ring.size() - 1, bge))
          throw std::runtime_error("Cannot generate surjection proof");
        surjection.bge_proofs.push_back(std::move(bge));
      }
      tx.token_proofs.emplace_back(std::move(surjection));
    }

    // Balance proof over inputs + C - outputs.
    if (with_balance_proof)
    {
      rct::zy_balance_proof balance{};
      // From the outputs as built, not as mutate_before_proofs left them.
      rct::subKeys(balance.P, rct::addKeys(pseudo_A, C), sum_out);
      if (!crypto::generate_linear_composition_proof(proof_message, balance.P, mask_delta, secret_x, balance.lcp))
        throw std::runtime_error("Cannot generate balance proof");
      tx.token_proofs.emplace_back(balance);
    }

    {
      rct::token_operation_proof proof{};
      proof.flags = 1;
      if (!crypto::generate_linear_composition_proof(rct::hash2rct(prefix), C_blinding, g, x, proof.composition_proof))
        throw std::runtime_error("Cannot generate composition proof");
      tx.token_proofs.emplace_back(proof);
    }
    {
      rct::token_operation_ownership_proof proof{};
      const auto owner_msg = rct::get_hf22_token_ownership_message(rct::hash2rct(prefix), tx.token_proofs);
      if (!crypto::generate_schnorr_sig(owner_msg, rct::scalarmultBase(owner_secret), owner_secret, proof.sig))
        throw std::runtime_error("Cannot generate ownership proof");
      tx.token_proofs.emplace_back(proof);
    }

    // The input signature covers the proof message and every token proof.
    if (input_amount > 0)
    {
      const rct::key sig_message = rct::get_hf22_token_sig_message(proof_message, tx.token_proofs);
      tx.zy_sig.emplace_back(rct::genZYSig(sig_message, {e.rings[0][0].dest}, {e.rings[0][0].mask},
          e.token_id_rings[0], spend, amount_diff, token_diff, pseudo_A, pseudo_T, 0));
    }
    return e;
  }
  // The reason rct::verTokenProofs gives for refusing `e`.
  static std::string proof_reason(const emission& e)
  {
    std::string reason;
    EXPECT_FALSE(rct::verTokenProofs(e.tx, e.rings, e.token_id_rings, reason));
    return reason;
  }
  // make_emission leaves out the token range proof, which is checked right
  // after the balance proof: being refused for that means every earlier step,
  // the balance proof included, was accepted.
  static bool passed_balance_step(const std::string& reason)
  {
    return reason.find("without an outputs range proof") != std::string::npos;
  }
  bool validate(const transaction& tx, std::string& reason)
  {
    return validate_tx_token_operations_against_db(db, tx, reason, feature::PRIVACY_TOKENS);
  }
};

TEST_F(TokenSecurity, MatchingOperationsPassAndEveryCrossTypedPairFails)
{
  std::string before;
  ASSERT_TRUE(static_cast<BlockchainDB&>(db).get_token_history(id, before));
  for (size_t op = 0; op < 4; ++op)
  {
    auto valid = make_tx(op);
    std::string reason;
    ASSERT_TRUE(validate(valid, reason)) << op << ": " << reason;
    for (size_t type = 0; type < 4; ++type)
    {
      if (type == op) continue;
      SCOPED_TRACE("operation=" + std::to_string(op) + " type=" + std::to_string(type));
      auto crossed = valid;
      crossed.type = types[type];
      EXPECT_FALSE(validate(crossed, reason));
      EXPECT_NE(reason.find("cross-typed"), std::string::npos) << reason;
      // Isolate proof-set prevalidation from unrelated signature requirements.
      crossed.token_proofs.clear();
      crossed.vin.clear();
      EXPECT_FALSE(rct::verTokenProofs(crossed, {}, {}, reason));
      EXPECT_NE(reason.find("cross-typed"), std::string::npos) << reason;
    }
  }
  std::string after;
  ASSERT_TRUE(static_cast<BlockchainDB&>(db).get_token_history(id, after));
  EXPECT_EQ(before, after);
}

TEST_F(TokenSecurity, BurnCannotUseNativeInputsToReduceTokenSupply)
{
  std::string reason;
  ASSERT_TRUE(validate(make_tx(3), reason)) << reason;
  auto tx = make_tx(3, false, false);
  EXPECT_FALSE(validate(tx, reason));
  EXPECT_NE(reason.find("must spend at least one"), std::string::npos) << reason;
  token_consensus_state state{};
  ASSERT_TRUE(load_token_state(db, id, state, reason));
  EXPECT_EQ(state.current_supply, 100);
}

// M9 regression: a pending update must not be invalidated by a third party's
// burn landing first. current_supply is chain-owned: the update's descriptor
// copy is ignored, never compared, and can never change the chain value.
TEST_F(TokenSecurity, BurnCannotInvalidatePendingUpdateAndSupplyIsChainOwned)
{
  token_consensus_state state{};
  std::string reason;
  ASSERT_TRUE(apply_token_operation_to_state(id, registration, state, reason)) << reason;

  // The owner builds an update restating the supply as it was at build time (100)...
  auto update = registration;
  update.operation_type = operation::update_token;
  update.fields |= token_field_token_id;
  update.token_id = id;
  update.descriptor.meta_info = "new meta";

  // ...then any holder's dust burn lands first and moves the supply.
  tx_extra_token_descriptor_operation burn{};
  burn.operation_type = operation::burn_token;
  burn.fields = token_field_token_id | token_field_amount;
  burn.token_id = id;
  burn.amount = 40;
  ASSERT_TRUE(apply_token_operation_to_state(id, burn, state, reason)) << reason;
  EXPECT_EQ(state.current_supply, 60);

  // The now-stale update still applies, and the supply keeps the chain value.
  ASSERT_TRUE(apply_token_operation_to_state(id, update, state, reason)) << reason;
  EXPECT_EQ(state.current_supply, 60);
  EXPECT_EQ(state.descriptor.current_supply, 60);
  EXPECT_EQ(state.descriptor.meta_info, "new meta");

  // Nor can an update smuggle a supply change in through its descriptor copy.
  auto inflate = update;
  inflate.descriptor.meta_info = "inflate";
  inflate.descriptor.current_supply = 1000;
  ASSERT_TRUE(apply_token_operation_to_state(id, inflate, state, reason)) << reason;
  EXPECT_EQ(state.current_supply, 60);
  EXPECT_EQ(state.descriptor.current_supply, 60);
}

// A burn lowers current_supply but must not hand mint headroom back: the cap
// is on cumulative issuance (total_minted), so the owner can only ever mint
// total_max_supply - total_minted, however much has been burned since.
TEST_F(TokenSecurity, BurnDoesNotRestoreMintHeadroom)
{
  auto op = [this](operation type, uint64_t amount) {
    tx_extra_token_descriptor_operation o{};
    o.operation_type = type;
    o.fields = token_field_token_id | token_field_amount;
    o.token_id = id;
    o.amount = amount;
    return o;
  };
  token_consensus_state state{};
  std::string reason;
  ASSERT_TRUE(apply_token_operation_to_state(id, registration, state, reason)) << reason;
  EXPECT_EQ(state.total_minted, 100); // initial supply counts as issued

  ASSERT_TRUE(apply_token_operation_to_state(id, op(operation::mint_token, 600), state, reason)) << reason;
  EXPECT_EQ(state.current_supply, 700);
  EXPECT_EQ(state.total_minted, 700);

  ASSERT_TRUE(apply_token_operation_to_state(id, op(operation::burn_token, 500), state, reason)) << reason;
  EXPECT_EQ(state.current_supply, 200);
  EXPECT_EQ(state.total_minted, 700); // unchanged by the burn

  // 300 remain mintable (1000 - 700); the 500 burned are gone for good.
  const auto before = serialization::dump_binary(state);
  EXPECT_FALSE(apply_token_operation_to_state(id, op(operation::mint_token, 301), state, reason));
  EXPECT_NE(reason.find("exceeds max supply"), std::string::npos) << reason;
  EXPECT_EQ(serialization::dump_binary(state), before); // rejected op leaves state untouched

  ASSERT_TRUE(apply_token_operation_to_state(id, op(operation::mint_token, 300), state, reason)) << reason;
  EXPECT_EQ(state.current_supply, 500);
  EXPECT_EQ(state.total_minted, 1000);
  EXPECT_FALSE(apply_token_operation_to_state(id, op(operation::mint_token, 1), state, reason));

  // Burning everything still leaves nothing to mint.
  ASSERT_TRUE(apply_token_operation_to_state(id, op(operation::burn_token, 500), state, reason)) << reason;
  EXPECT_EQ(state.current_supply, 0);
  EXPECT_FALSE(apply_token_operation_to_state(id, op(operation::mint_token, 1), state, reason));
}

// The id function itself decides, by operation type, where an id comes from:
// a register can never choose its own id, and the other operations must name
// their token explicitly rather than have it re-derived from a descriptor.
TEST_F(TokenSecurity, TokenIdSourceIsFixedByOperationType)
{
  crypto::token_id chosen{};
  chosen.data[0] = 0x42; // arbitrary attacker-picked id

  // register: an explicit id is ignored; the derived id is returned.
  auto reg = registration;
  reg.fields |= token_field_token_id;
  reg.token_id = chosen;
  EXPECT_EQ(get_or_calculate_token_id(reg), id);
  EXPECT_NE(get_or_calculate_token_id(reg), chosen);
  // ...and the operation is still rejected outright by the validator.
  std::string reason;
  EXPECT_FALSE(validate_token_descriptor_operation(reg, reason));
  EXPECT_NE(reason.find("must not carry an explicit token_id"), std::string::npos) << reason;

  for (operation type : {operation::mint_token, operation::update_token, operation::burn_token})
  {
    SCOPED_TRACE(static_cast<int>(type));
    // With the field set, the named id is used.
    auto op = registration;
    op.operation_type = type;
    op.fields = token_field_descriptor | token_field_token_id | token_field_amount;
    op.token_id = id;
    op.amount = 1;
    EXPECT_EQ(get_or_calculate_token_id(op), id);

    // Without it, the id is NOT re-derived from the embedded descriptor.
    op.fields = token_field_descriptor | token_field_amount;
    EXPECT_EQ(get_or_calculate_token_id(op), crypto::null_tid);
    EXPECT_FALSE(validate_token_descriptor_operation(op, reason));
  }

  // Undefined operation type never yields an id.
  auto undefined = registration;
  undefined.operation_type = operation::undefined;
  EXPECT_EQ(get_or_calculate_token_id(undefined), crypto::null_tid);
}

// A register must be signed by the owner named in its descriptor, over the tx
// prefix (which covers the outputs). The descriptor and salt are public once a
// register is broadcast, so the signature is what ties a token id to the
// outputs its owner chose.
TEST_F(TokenSecurity, RegisterRequiresOwnerSignatureOverThisTransaction)
{
  auto ownership = [](transaction& tx) -> rct::token_operation_ownership_proof& {
    for (auto& proof : tx.token_proofs)
      if (auto* p = std::get_if<rct::token_operation_ownership_proof>(&proof))
        return *p;
    throw std::runtime_error("no ownership proof");
  };
  auto expect_rejected = [this](const transaction& tx) {
    std::string reason;
    EXPECT_FALSE(validate(tx, reason));
    EXPECT_NE(reason.find("ownership proof for registration"), std::string::npos) << reason;
  };
  std::string reason;
  const auto valid = make_tx(0);
  ASSERT_TRUE(validate(valid, reason)) << reason;

  // No ownership proof at all.
  auto missing = valid;
  missing.token_proofs.erase(std::remove_if(missing.token_proofs.begin(), missing.token_proofs.end(),
      [](const auto& p) { return std::holds_alternative<rct::token_operation_ownership_proof>(p); }),
      missing.token_proofs.end());
  expect_rejected(missing);

  // Signed by a key other than descriptor.owner.
  crypto::hash prefix;
  get_transaction_prefix_hash(valid, prefix);
  const rct::key other_secret = rct::d2h(99);
  auto wrong_signer = valid;
  ASSERT_TRUE(crypto::generate_schnorr_sig(
      rct::get_hf22_token_ownership_message(rct::hash2rct(prefix), wrong_signer.token_proofs),
      rct::scalarmultBase(other_secret), other_secret, ownership(wrong_signer).sig));
  expect_rejected(wrong_signer);

  // Signed by the owner, but over the prefix hash alone: the signature must
  // cover the other token proofs as well.
  auto prefix_only = valid;
  ASSERT_TRUE(crypto::generate_schnorr_sig(rct::hash2rct(prefix), rct::scalarmultBase(owner_secret),
      owner_secret, ownership(prefix_only).sig));
  expect_rejected(prefix_only);

  // The owner's signature from one register does not carry over to a tx with
  // the same descriptor but a different prefix, even when everything that
  // needs no owner key (here the amount-commitment proof) is redone for it.
  auto other_prefix = valid;
  other_prefix.output_unlock_times[0] = 1;
  get_transaction_prefix_hash(other_prefix, prefix);
  for (auto& proof : other_prefix.token_proofs)
    if (auto* p = std::get_if<rct::token_operation_proof>(&proof))
      ASSERT_TRUE(crypto::generate_linear_composition_proof(rct::hash2rct(prefix),
          rct::scalarmultBase(mask), mask, rct::zero(), p->composition_proof));
  expect_rejected(other_prefix);
}

TEST_F(TokenSecurity, EmissionCannotUseBurnCommitmentExemption)
{
  for (size_t kind : {size_t{0}, size_t{1}})
  {
    std::string reason;
    ASSERT_TRUE(validate(make_tx(kind), reason)) << reason;
    // Whether the outputs back the declared amount is no longer decided here:
    // the declared amount is part of the balance proof, which
    // rct::verTokenProofs checks (see EmissionBalanceCountsOnlyNewTokens).
    // A burn descriptor must not turn a mint/deploy into the burn early-return.
    auto tx = make_tx(3);
    tx.type = types[kind];
    EXPECT_FALSE(validate(tx, reason));
    EXPECT_NE(reason.find("cross-typed"), std::string::npos) << reason;
  }
}

// M7 regression (weak keys): an owner key that is not a canonical point in the
// prime-order subgroup would make the ownership Schnorr signature forgeable
// (identity: anyone verifies; small order / torsion: key equivocation), so
// consensus must reject it at registration and at ownership transfer alike.
TEST_F(TokenSecurity, WeakOrMalformedOwnerKeysRejected)
{
  const char* bad_keys[] = {
    "0000000000000000000000000000000000000000000000000000000000000000", // null (also an order-4 point encoding)
    "0100000000000000000000000000000000000000000000000000000000000000", // identity
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order-2 point
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order-8 point
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order-8 point
  };
  std::string reason;
  for (const char* hex : bad_keys)
  {
    SCOPED_TRACE(hex);

    // Registration with a weak owner key is rejected.
    auto reg = registration;
    reg.descriptor.ticker = "BAD";
    ASSERT_TRUE(tools::hex_to_type(hex, reg.descriptor.owner));
    token_consensus_state state{};
    EXPECT_FALSE(apply_token_operation_to_state(get_or_calculate_token_id(reg), reg, state, reason));
    EXPECT_NE(reason.find("owner"), std::string::npos) << reason;

    // ...and so is an ownership transfer to such a key.
    auto up = registration;
    up.operation_type = operation::update_token;
    up.fields |= token_field_token_id;
    up.token_id = id;
    ASSERT_TRUE(tools::hex_to_type(hex, up.descriptor.owner));
    token_consensus_state tstate{};
    ASSERT_TRUE(apply_token_operation_to_state(id, registration, tstate, reason)) << reason;
    EXPECT_FALSE(apply_token_operation_to_state(id, up, tstate, reason));
    EXPECT_NE(reason.find("owner"), std::string::npos) << reason;

  }
}

// M7 regression (typos): the JSON owner field must be a wallet address, whose
// base58 checksum catches a mistyped owner at parse time; raw hex keys have no
// redundancy (one wrong character silently locks the token forever), so they
// are rejected outright.
TEST_F(TokenSecurity, JsonOwnerMustBeAChecksummedAddress)
{
  account_public_address addr{};
  addr.m_spend_public_key = registration.descriptor.owner;
  addr.m_view_public_key = rct::rct2pk(rct::scalarmultBase(rct::d2h(5)));
  const std::string address = get_account_address_as_str(network_type::MAINNET, false, addr);

  const auto json_with_owner = [](const std::string& owner) {
    return std::string{"{\"ticker\":\"ADDR\",\"full_name\":\"Addr token\","
        "\"total_max_supply\":1000,\"owner\":\""} + owner + "\"}";
  };

  // A valid address parses to its spend public key.
  token_descriptor_base d{};
  std::string reason;
  ASSERT_TRUE(load_token_descriptor_from_json(json_with_owner(address), d, reason)) << reason;
  EXPECT_EQ(d.owner, registration.descriptor.owner);

  // A one-character typo breaks the base58 checksum and is rejected.
  std::string typo = address;
  typo[typo.size() / 2] = typo[typo.size() / 2] == '3' ? '4' : '3';
  token_descriptor_base d2{};
  EXPECT_FALSE(load_token_descriptor_from_json(json_with_owner(typo), d2, reason));
  EXPECT_NE(reason.find("owner"), std::string::npos) << reason;

  // A raw hex key, even a valid one, is rejected: it has no checksum.
  token_descriptor_base d3{};
  EXPECT_FALSE(load_token_descriptor_from_json(
      json_with_owner(tools::type_to_hex(registration.descriptor.owner)), d3, reason));
  EXPECT_NE(reason.find("address"), std::string::npos) << reason;
}

// H1 regression: a registration seen in the mempool cannot be re-issued with
// the initial supply redirected. Every other proof on a register tx can be
// rebuilt from tx-local secrets, so the ownership signature by the DECLARED
// owner over the tx prefix hash (which covers vout) is what binds the supply
// destinations to the owner.
TEST_F(TokenSecurity, RegistrationCannotBeFrontRunToRedirectSupply)
{
  std::string reason;
  const auto victim = make_tx(0);
  ASSERT_TRUE(validate(victim, reason)) << reason;

  // Missing ownership proof: rejected.
  auto unsigned_reg = victim;
  unsigned_reg.token_proofs.erase(
      std::remove_if(unsigned_reg.token_proofs.begin(), unsigned_reg.token_proofs.end(),
                     [](const auto& p) {
                       return std::holds_alternative<rct::token_operation_ownership_proof>(p);
                     }),
      unsigned_reg.token_proofs.end());
  EXPECT_FALSE(validate(unsigned_reg, reason));
  EXPECT_NE(reason.find("ownership"), std::string::npos) << reason;

  // Signed by a key other than the declared owner: rejected.
  const rct::key attacker_secret = rct::d2h(99);
  auto wrong_key = make_tx(0, false, true, false, {}, &attacker_secret);
  EXPECT_FALSE(validate(wrong_key, reason));
  EXPECT_NE(reason.find("ownership"), std::string::npos) << reason;

  // The full front-run: the attacker rebuilds the registration with the same
  // descriptor but the supply sent to their own stealth addresses, regenerates
  // every tx-local proof (which they can), and transplants the victim's
  // ownership signature, which no longer matches the rebuilt prefix hash.
  const auto redirect_supply = [&attacker_secret](transaction& tx) {
    for (auto& out : tx.vout)
      if (auto* zy = std::get_if<tx_out_zyphora>(&out.target))
        zy->stealth_address = rct::rct2pk(rct::scalarmultBase(attacker_secret));
  };
  auto front_run = make_tx(0, false, true, false, redirect_supply, &attacker_secret);
  for (auto& p : front_run.token_proofs)
    if (auto* mine = std::get_if<rct::token_operation_ownership_proof>(&p))
      for (const auto& vp : victim.token_proofs)
        if (const auto* theirs = std::get_if<rct::token_operation_ownership_proof>(&vp))
          *mine = *theirs;
  EXPECT_FALSE(validate(front_run, reason));
  EXPECT_NE(reason.find("ownership"), std::string::npos) << reason;

  // Nothing was written: the redirected registration must not exist.
  token_consensus_state state{};
  auto new_op = registration;
  new_op.descriptor.ticker = "NEW";
  EXPECT_FALSE(load_token_state(db, get_or_calculate_token_id(new_op), state, reason) && state.exists);
}

TEST_F(TokenSecurity, DuplicateOperationsRejectedAtBothValidationLayers)
{
  for (size_t kind = 0; kind < 4; ++kind)
  {
    SCOPED_TRACE(kind);
    auto tx = make_tx(kind, true);
    std::string reason;
    EXPECT_FALSE(validate(tx, reason));
    EXPECT_NE(reason.find("exactly one"), std::string::npos) << reason;
    tx.token_proofs.clear();
    tx.vin.clear();
    EXPECT_FALSE(rct::verTokenProofs(tx, {}, {}, reason));
    EXPECT_NE(reason.find("exactly one"), std::string::npos) << reason;
  }
}

TEST_F(TokenSecurity, ReusedTransactionObjectDoesNotCarryTokenSections)
{
  // A native transaction with no privacy-token content.
  transaction native{};
  native.version = txversion::v4_tx_types;
  native.type = txtype::standard;
  txin_to_key in{};
  in.key_offsets = {1};
  native.vin.emplace_back(in);
  native.vout.push_back(tx_out{0, txout_to_key{rct::rct2pk(rct::scalarmultBase(mask))}});
  native.output_unlock_times.resize(native.vout.size());
  native.rct_signatures.type = rct::RCTType::Null;
  const std::string native_blob = serialization::dump_binary(native);

  // Parse it into an object that still holds a token transaction's
  // signatures and proofs, as happens when one object is reused per blob.
  transaction reused = make_tx(1);
  reused.zy_sig.emplace_back(rct::ZY_sig{});
  ASSERT_FALSE(reused.token_proofs.empty());

  ASSERT_NO_THROW(serialization::parse_binary(native_blob, reused));
  EXPECT_TRUE(reused.token_proofs.empty());
  EXPECT_TRUE(reused.zy_sig.empty());
  EXPECT_FALSE(tx_has_privacy_token_content(reused));
  EXPECT_EQ(serialization::dump_binary(reused), native_blob);

  // The pruned parse path must not keep them either.
  transaction reused_base = make_tx(1);
  reused_base.zy_sig.emplace_back(rct::ZY_sig{});
  serialization::binary_string_unarchiver ba{native_blob};
  ASSERT_NO_THROW(reused_base.serialize_base(ba));
  EXPECT_TRUE(reused_base.token_proofs.empty());
  EXPECT_TRUE(reused_base.zy_sig.empty());
}

// The token proofs are part of the transaction hash. The amount-commitment
// proof of a mint is built from the output masks, which the recipient of the
// minted outputs also knows, so a second valid proof can be made without the
// owner. The owner's signature covers the proofs, so such a replacement
// invalidates the transaction and its hash cannot be changed that way.
TEST_F(TokenSecurity, TokenProofsCannotBeReplacedWithoutTheOwnerKey)
{
  for (size_t kind : {size_t{0}, size_t{1}})
  {
    SCOPED_TRACE(kind);
    std::string reason;
    const auto valid = make_tx(kind);
    ASSERT_TRUE(validate(valid, reason)) << reason;

    crypto::hash prefix;
    get_transaction_prefix_hash(valid, prefix);

    auto replaced = valid;
    auto* aop = std::get_if<rct::token_operation_proof>(&replaced.token_proofs[0]);
    ASSERT_NE(aop, nullptr);
    const auto before = serialization::dump_binary(*aop);
    ASSERT_TRUE(crypto::generate_linear_composition_proof(rct::hash2rct(prefix),
        rct::scalarmultBase(mask), mask, rct::zero(), aop->composition_proof));
    ASSERT_NE(before, serialization::dump_binary(*aop)); // a different, equally valid proof

    EXPECT_FALSE(validate(replaced, reason));
    EXPECT_NE(reason.find("ownership proof"), std::string::npos) << reason;
  }
}

TEST_F(TokenSecurity, TokenProofSetHasOneCanonicalEncoding)
{
  // Prevalidation runs before any signature or proof check, so these txs only
  // need to reach it; later steps may fail for unrelated reasons (missing
  // surjection/range proofs), which is why only the reason is inspected.
  auto prevalidation_reason = [](const transaction& tx) {
    std::string reason;
    rct::verTokenProofs(tx, {}, {}, reason);
    return reason;
  };
  auto is_layout_error = [](const std::string& reason) {
    return reason.find("canonical order") != std::string::npos ||
           reason.find("invalid flags") != std::string::npos ||
           reason.find("without zyphora inputs") != std::string::npos;
  };

  // The wallet's own layouts are accepted by the layout checks.
  for (size_t kind = 0; kind < 3; ++kind)
  {
    SCOPED_TRACE(kind);
    const std::string reason = prevalidation_reason(make_tx(kind));
    EXPECT_FALSE(is_layout_error(reason)) << reason;
  }

  // Reordering: mint carries {amount-commitment, ownership}.
  {
    auto tx = make_tx(1);
    ASSERT_EQ(tx.token_proofs.size(), 2u);
    std::swap(tx.token_proofs[0], tx.token_proofs[1]);
    EXPECT_NE(prevalidation_reason(tx).find("canonical order"), std::string::npos);
  }

  // Duplicates are rejected by the same ordering rule.
  {
    auto tx = make_tx(2);
    tx.token_proofs.push_back(tx.token_proofs.back());
    EXPECT_NE(prevalidation_reason(tx).find("canonical order"), std::string::npos);
  }

  // Undefined flag bits.
  for (uint8_t flags : {uint8_t{0}, uint8_t{3}, uint8_t{0x81}, uint8_t{0xff}})
  {
    SCOPED_TRACE(int{flags});
    auto tx = make_tx(0);
    auto* aop = std::get_if<rct::token_operation_proof>(&tx.token_proofs[0]);
    ASSERT_NE(aop, nullptr);
    aop->flags = flags;
    EXPECT_NE(prevalidation_reason(tx).find("invalid flags"), std::string::npos);
  }

  // ...and they cannot be decoded from the wire either.
  {
    auto tx = make_tx(0);
    auto proof = std::get<rct::token_operation_proof>(tx.token_proofs[0]);
    std::string blob = serialization::dump_binary(proof);
    ASSERT_EQ(static_cast<uint8_t>(blob[0]), 1);
    rct::token_operation_proof parsed{};
    ASSERT_NO_THROW(serialization::parse_binary(blob, parsed));
    blob[0] = 3;
    EXPECT_THROW(serialization::parse_binary(blob, parsed), std::exception);
  }

  // A balance proof on a tx without zyphora inputs is only allowed on a
  // register or mint, where it is required and verified (see
  // EmissionBalanceCountsOnlyNewTokens). On an update it would be an
  // unverified entry.
  for (size_t kind = 0; kind < 3; ++kind)
  {
    SCOPED_TRACE(kind);
    auto tx = make_tx(kind);
    tx.token_proofs.insert(tx.token_proofs.begin(), rct::zy_balance_proof{});
    const bool refused_as_layout = prevalidation_reason(tx).find("without zyphora inputs") != std::string::npos;
    EXPECT_EQ(refused_as_layout, kind == 2);
  }
}

// A register or mint must carry a balance proof over
//   token inputs + declared amount == token outputs,
// so the supply counters, which rise by the declared amount, rise by exactly
// the tokens the transaction creates.
TEST_F(TokenSecurity, EmissionBalanceCountsOnlyNewTokens)
{
  const std::vector<uint64_t> hundred = {60, 40};

  for (size_t kind : {size_t{0}, size_t{1}})
  {
    SCOPED_TRACE(kind);
    // Outputs equal to the declared amount.
    EXPECT_TRUE(passed_balance_step(proof_reason(make_emission(kind, 0, 100, hundred))));

    // The balance proof cannot be left out...
    EXPECT_NE(proof_reason(make_emission(kind, 0, 100, hundred, false)).find("missing zy_balance_proof for token emission"),
        std::string::npos);
    // ...or be an empty one.
    {
      auto e = make_emission(kind, 0, 100, hundred);
      for (auto& proof : e.tx.token_proofs)
        if (auto* balance = std::get_if<rct::zy_balance_proof>(&proof))
          *balance = {};
      EXPECT_FALSE(passed_balance_step(proof_reason(e)));
    }

    // More tokens created than declared, and fewer.
    EXPECT_NE(proof_reason(make_emission(kind, 0, 100, {60, 41})).find("zy_balance_proof verification failed"), std::string::npos);
    EXPECT_NE(proof_reason(make_emission(kind, 0, 100, {60, 39})).find("zy_balance_proof verification failed"), std::string::npos);
  }

  // A mint that also spends a token input: the outputs must hold the input
  // plus the declared amount.
  EXPECT_TRUE(passed_balance_step(proof_reason(make_emission(1, 40, 100, {90, 50}))));

  // A mint whose outputs only pass the spent input on creates nothing, so it
  // must not be accepted with a non-zero declared amount.
  EXPECT_NE(proof_reason(make_emission(1, 100, 100, hundred)).find("zy_balance_proof verification failed"), std::string::npos);
  // Nor may the input cover part of the declared amount.
  EXPECT_NE(proof_reason(make_emission(1, 40, 100, hundred)).find("zy_balance_proof verification failed"), std::string::npos);
}

TEST_F(TokenSecurity, PoppingABlockAlsoRewindsItsTokenState)
{
  // Two stored blocks; token operations are applied for the top one exactly
  // as block acceptance does.
  for (uint64_t h = 0; h < 2; ++h)
  {
    block blk{};
    if (h) blk.prev_id = db.get_block_hash_from_height(h - 1);
    blk.timestamp = h;
    blk.miner_tx.version = txversion::v2_ringct;
    blk.miner_tx.vin.emplace_back(txin_gen{h});
    db_wtxn_guard guard(&db);
    db.add_block({blk, block_to_blob(blk)}, 1, 1, 1, 1, {});
    guard.stop();
  }
  ASSERT_EQ(db.height(), 2u);
  const uint64_t top_height = 1;

  const transaction registration_tx = make_tx(0); // registers a second token
  tx_extra_token_descriptor_operation new_op{};
  ASSERT_TRUE(get_token_descriptor_operation_from_tx_extra(registration_tx.extra, new_op, 0));
  const crypto::token_id new_id = get_or_calculate_token_id(new_op);
  std::string reason;
  {
    db_wtxn_guard guard(&db);
    ASSERT_TRUE(apply_tokens_from_block(db, top_height, {registration_tx, make_tx(1)}, &reason)) << reason;
    guard.stop();
  }
  token_consensus_state state{};
  ASSERT_TRUE(load_token_state(db, id, state, reason)) << reason;
  ASSERT_EQ(state.current_supply, 110u);
  ASSERT_TRUE(load_token_state(db, new_id, state, reason)) << reason;
  ASSERT_TRUE(state.exists);

  // Pop the top block the way startup does when the fork table no longer
  // matches the stored block versions.
  ASSERT_TRUE(db.batch_start());
  block popped{};
  std::vector<transaction> popped_txs;
  ASSERT_TRUE(pop_block_and_rewind_tokens(db, popped, popped_txs, &reason)) << reason;
  db.batch_stop();

  EXPECT_EQ(db.height(), 1u);
  ASSERT_TRUE(load_token_state(db, id, state, reason)) << reason;
  EXPECT_TRUE(state.exists);
  EXPECT_EQ(state.current_supply, 100u);
  ASSERT_TRUE(load_token_state(db, new_id, state, reason)) << reason;
  EXPECT_FALSE(state.exists);
  std::string undo;
  EXPECT_FALSE(static_cast<BlockchainDB&>(db).get_token_undo(top_height, undo));
}

TEST_F(TokenSecurity, BlockAllowsOneRegisterMintOrUpdatePerToken)
{
  // Each operation alone passes the per-transaction validator, which only sees
  // committed state; the block-level rule is what stops them being combined.
  std::string reason;
  for (size_t kind = 0; kind < 4; ++kind)
    ASSERT_TRUE(validate(make_tx(kind), reason)) << kind << ": " << reason;

  const size_t update = 2, mint = 1, burn = 3, reg = 0;
  // Ownership transfer followed by a mint signed by the previous owner.
  {
    std::unordered_set<crypto::token_id> seen;
    ASSERT_TRUE(check_block_token_op_exclusivity(make_tx(update), seen, reason)) << reason;
    EXPECT_FALSE(check_block_token_op_exclusivity(make_tx(mint), seen, reason));
    EXPECT_NE(reason.find("more than one"), std::string::npos) << reason;
  }
  // Every ordered pair of register/mint/update on one token is rejected.
  for (size_t first : {mint, update})
    for (size_t second : {mint, update})
    {
      SCOPED_TRACE(std::to_string(first) + "," + std::to_string(second));
      std::unordered_set<crypto::token_id> seen;
      ASSERT_TRUE(check_block_token_op_exclusivity(make_tx(first), seen, reason)) << reason;
      EXPECT_FALSE(check_block_token_op_exclusivity(make_tx(second), seen, reason));
    }
  // Burn is exempt, as in the mempool, and a different token is unaffected.
  {
    std::unordered_set<crypto::token_id> seen;
    ASSERT_TRUE(check_block_token_op_exclusivity(make_tx(mint), seen, reason)) << reason;
    EXPECT_TRUE(check_block_token_op_exclusivity(make_tx(burn), seen, reason)) << reason;
    EXPECT_TRUE(check_block_token_op_exclusivity(make_tx(burn), seen, reason)) << reason;
    EXPECT_TRUE(check_block_token_op_exclusivity(make_tx(reg), seen, reason)) << reason;
  }
  // A native transaction carries no token operation.
  {
    std::unordered_set<crypto::token_id> seen;
    transaction native{};
    native.version = txversion::v4_tx_types;
    native.type = txtype::standard;
    EXPECT_TRUE(check_block_token_op_exclusivity(native, seen, reason)) << reason;
    EXPECT_TRUE(seen.empty());
  }
}

TEST_F(TokenSecurity, MetaInfoMustBeUtf8)
{
  std::string error;
  auto d = registration.descriptor;
  for (const std::string ok : {std::string{""}, std::string{"Website: priv.io, Telegram: @priv"},
                               std::string{"\xe0\xae\xb5\xe0\xae\xa3\xe0\xae\x95\xe0\xaf\x8d\xe0\xae\x95\xe0\xae\xae\xe0\xaf\x8d"},
                               std::string{"\xf0\x9f\x9a\x80"}})
  {
    d.meta_info = ok;
    EXPECT_TRUE(validate_token_descriptor_for_registration(d, error)) << error;
  }
  // Raw bytes, an overlong '/', a UTF-16 surrogate, a code point past U+10FFFF
  // and a truncated sequence.
  for (const std::string bad : {std::string{"bad \xff\xfe bytes"}, std::string{"\xc0\xaf"},
                                std::string{"\xed\xa0\x80"}, std::string{"\xf4\x90\x80\x80"},
                                std::string{"\xe2\x82"}})
  {
    d.meta_info = bad;
    EXPECT_FALSE(validate_token_descriptor_for_registration(d, error));
    EXPECT_NE(error.find("UTF-8"), std::string::npos) << error;
  }

  // The same rule binds an update, which replaces meta_info on chain.
  token_consensus_state state{};
  std::string reason;
  ASSERT_TRUE(apply_token_operation_to_state(id, registration, state, reason)) << reason;
  auto update = registration;
  update.operation_type = operation::update_token;
  update.fields |= token_field_token_id;
  update.token_id = id;
  update.descriptor.meta_info = "bad \xff\xfe bytes";
  EXPECT_FALSE(apply_token_operation_to_state(id, update, state, reason));
  EXPECT_NE(reason.find("UTF-8"), std::string::npos) << reason;
}

TEST_F(TokenSecurity, OperationsCarryOnlyTheirOwnFields)
{
  // The wallet's layouts are accepted.
  std::string reason;
  for (size_t kind = 0; kind < 4; ++kind)
    ASSERT_TRUE(validate(make_tx(kind), reason)) << kind << ": " << reason;

  auto check = [](tx_extra_token_descriptor_operation op) {
    std::string reason;
    EXPECT_FALSE(validate_token_descriptor_operation(op, reason));
    EXPECT_NE(reason.find("does not use"), std::string::npos) << reason;
  };
  auto mint_like = [this](operation type) {
    tx_extra_token_descriptor_operation op{};
    op.operation_type = type;
    op.fields = token_field_token_id | token_field_amount;
    op.token_id = id;
    op.amount = 1;
    return op;
  };

  // A descriptor riding along on a mint or burn, e.g. advertising another
  // token's ticker, or a salt that only a registration uses.
  for (operation type : {operation::mint_token, operation::burn_token})
  {
    SCOPED_TRACE(static_cast<int>(type));
    auto op = mint_like(type);
    op.fields |= token_field_descriptor;
    op.descriptor = registration.descriptor;
    op.descriptor.ticker = "BDX";
    check(op);
    op = mint_like(type);
    op.fields |= token_field_token_id_salt;
    check(op);
  }
  // An update has no amount or commitment.
  {
    auto op = registration;
    op.operation_type = operation::update_token;
    op.fields |= token_field_token_id | token_field_amount;
    op.token_id = id;
    op.amount = 1;
    check(op);
  }
  // A registration has no amount (its supply is in the descriptor).
  {
    auto op = registration;
    op.fields |= token_field_amount;
    op.amount = 1;
    check(op);
  }
}

// Releases from before the privacy-token fork do not know the two token
// tx_extra tags: they accept a standard tx carrying them and read every field
// of that extra as absent. Until the fork an upgraded node must do the same,
// or the two releases disagree on the tx and on the block that contains it.
TEST_F(TokenSecurity, TokenFieldsInTxExtraAreInertBeforeTheFork)
{
  struct restore_flag
  {
    const bool was = token_tx_extra_fields_enabled();
    ~restore_flag() { set_token_tx_extra_fields_enabled(was); }
  } restore;

  for (const bool collateral : {false, true})
  {
    SCOPED_TRACE(collateral ? "collateral lock" : "token operation");
    transaction tx{};
    tx.version = txversion::v4_tx_types;
    tx.type = txtype::standard;
    if (collateral)
      ASSERT_TRUE(add_collateral_lock_to_tx_extra(tx.extra, tx_extra_collateral_lock{}));
    else
      ASSERT_TRUE(add_token_descriptor_operation_to_tx_extra(tx.extra, registration));
    ASSERT_TRUE(add_burned_amount_to_tx_extra(tx.extra, 12345));

    // Before the fork: not a reason to reject, and the whole extra reads as
    // unparseable, so the burn a pre-fork release cannot see is not seen here.
    set_token_tx_extra_fields_enabled(false);
    EXPECT_FALSE(tx_has_privacy_token_content(tx));
    std::string reason;
    EXPECT_TRUE(validate_tx_token_operations_against_db(db, tx, reason, hf::hf21_bulletproof_plus)) << reason;
    std::vector<tx_extra_field> fields;
    EXPECT_FALSE(parse_tx_extra(tx.extra, fields));
    EXPECT_TRUE(fields.empty());
    EXPECT_EQ(get_burned_amount_from_tx_extra(tx.extra), 0u);
    tx_extra_token_descriptor_operation op{};
    EXPECT_FALSE(get_token_descriptor_operation_from_tx_extra(tx.extra, op));

    // From the fork on the fields are read normally, and a token operation
    // outside a token tx type is rejected by the token rules.
    set_token_tx_extra_fields_enabled(true);
    EXPECT_TRUE(parse_tx_extra(tx.extra, fields));
    EXPECT_EQ(fields.size(), 2u);
    EXPECT_EQ(get_burned_amount_from_tx_extra(tx.extra), 12345u);
    if (!collateral)
      EXPECT_FALSE(validate_tx_token_operations_against_db(db, tx, reason, feature::PRIVACY_TOKENS));
  }

  // What a pre-fork release cannot parse is still rejected before the fork.
  set_token_tx_extra_fields_enabled(false);
  for (size_t kind = 0; kind < 4; ++kind)
    EXPECT_TRUE(tx_has_privacy_token_content(make_tx(kind))) << kind;
  transaction with_token_output{};
  with_token_output.version = txversion::v4_tx_types;
  with_token_output.type = txtype::standard;
  with_token_output.vout.push_back(tx_out{0, tx_out_zyphora{}});
  EXPECT_TRUE(tx_has_privacy_token_content(with_token_output));

  // An extra without token fields is unaffected by the switch.
  std::vector<uint8_t> plain;
  ASSERT_TRUE(add_burned_amount_to_tx_extra(plain, 7));
  EXPECT_EQ(get_burned_amount_from_tx_extra(plain), 7u);
}

// The TDO's token_id and amount_commitment, and the zyphora outputs'
// amount_commitments, are attacker-supplied bytes that reach rct point
// arithmetic whose decode helpers throw on invalid encodings. Consensus
// validation must reject such transactions as invalid, never unwind.
TEST_F(TokenSecurity, MalformedPointsAreRejectedWithoutThrowing)
{
  // Bytes that are not a valid point encoding at all.
  rct::key not_a_point = rct::zero();
  ge_p3 tmp;
  while (ge_frombytes_vartime(&tmp, not_a_point.bytes) == 0)
    ++not_a_point.bytes[0];

  // A valid encoding outside the main subgroup (an order-8 point).
  rct::key torsion;
  ASSERT_TRUE(tools::hex_to_type("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", torsion));
  ASSERT_EQ(ge_frombytes_vartime(&tmp, torsion.bytes), 0);
  ASSERT_FALSE(rct::isInMainSubgroup(torsion));

  std::string reason;
  for (const rct::key& bad : {not_a_point, torsion})
  {
    // Field-level validation rejects a bad token_id and a bad
    // amount_commitment outright.
    auto op = registration;
    op.operation_type = operation::mint_token;
    op.fields = token_field_token_id | token_field_amount | token_field_amount_commitment;
    op.amount = 10;
    std::memcpy(op.token_id.data, bad.bytes, sizeof(bad.bytes));
    op.amount_commitment = rct::rct2pk(rct::scalarmultBase(mask));
    EXPECT_FALSE(validate_token_descriptor_operation(op, reason)) << reason;

    op.token_id = id;
    std::memcpy(op.amount_commitment.data, bad.bytes, sizeof(bad.bytes));
    EXPECT_FALSE(validate_token_descriptor_operation(op, reason)) << reason;

    // The same rejection holds through the full db validator (this path threw
    // before the fields were validated as curve points).
    transaction tx{};
    tx.version = txversion::v4_tx_types;
    tx.type = txtype::mint_token;
    std::memcpy(op.amount_commitment.data, rct::scalarmultBase(mask).bytes, 32);
    std::memcpy(op.token_id.data, bad.bytes, sizeof(bad.bytes));
    ASSERT_TRUE(add_token_descriptor_operation_to_tx_extra(tx.extra, op));
    EXPECT_NO_THROW(EXPECT_FALSE(validate(tx, reason)) << reason);
  }

  // Output commitments are decoded by the balance step of rct::verTokenProofs;
  // a malformed one must come back as "invalid", not as an exception.
  const auto malformed = make_emission(1, 0, 10, {4, 6}, true, [&](transaction& mtx) {
    auto& z = std::get<tx_out_zyphora>(mtx.vout[1].target);
    std::memcpy(z.amount_commitment.data, not_a_point.bytes, sizeof(not_a_point.bytes));
  });
  EXPECT_NO_THROW(EXPECT_FALSE(rct::verTokenProofs(malformed.tx, malformed.rings, malformed.token_id_rings, reason)) << reason);
  EXPECT_FALSE(passed_balance_step(reason)) << reason;
}

// A tx with token outputs may have at most TX_BULLETPROOF_PLUS_MAX_OUTPUTS
// outputs in total, native and token together.
// The token writers open a txn of their own when no block/batch write txn is
// open. A cursor on such a txn dies with it, so repeated standalone calls must
// each get a fresh cursor instead of reusing a cached one.
TEST_F(TokenSecurity, TokenWritersWorkRepeatedlyWithoutAWriteTxn)
{
  BlockchainDB& bdb = db;
  crypto::token_id other = id;
  other.data[0] ^= 1;

  bdb.set_token_history(id, "first");
  bdb.set_token_history(other, "second");
  bdb.set_token_undo(7, "undo-7");
  bdb.set_token_undo(8, "undo-8");

  std::string data;
  ASSERT_TRUE(bdb.get_token_history(id, data));
  EXPECT_EQ(data, "first");
  ASSERT_TRUE(bdb.get_token_history(other, data));
  EXPECT_EQ(data, "second");
  ASSERT_TRUE(bdb.get_token_undo(8, data));
  EXPECT_EQ(data, "undo-8");

  EXPECT_TRUE(bdb.remove_token_history(id));
  EXPECT_FALSE(bdb.remove_token_history(id));
  EXPECT_TRUE(bdb.remove_token_history(other));
  EXPECT_TRUE(bdb.del_token_undo(7));
  EXPECT_FALSE(bdb.del_token_undo(7));
  EXPECT_TRUE(bdb.del_token_undo(8));
  EXPECT_FALSE(bdb.token_exists(id));

  // A later block write txn still gets a working cached cursor.
  {
    db_wtxn_guard guard(&db);
    bdb.set_token_history(id, "in-block");
    bdb.set_token_history(other, "in-block-2");
    guard.stop();
  }
  ASSERT_TRUE(bdb.get_token_history(other, data));
  EXPECT_EQ(data, "in-block-2");
}

TEST(TokenOutputLimit, TooManyOutputsRejectedBeforeAnyProofIsRead)
{
  const size_t max = TX_BULLETPROOF_PLUS_MAX_OUTPUTS;
  auto make = [](size_t native, size_t token) {
    transaction tx{};
    tx.version = txversion::v4_tx_types;
    tx.type = txtype::standard;
    tx.vout.assign(native, tx_out{0, txout_to_key{}});
    tx.vout.insert(tx.vout.end(), token, tx_out{0, tx_out_zyphora{}});
    return tx;
  };
  auto over_limit = [](const transaction& tx) {
    std::string reason;
    EXPECT_FALSE(rct::verTokenProofs(tx, {}, {}, reason)); // no proofs: fails either way
    return reason.find("too many outputs") != std::string::npos;
  };
  EXPECT_TRUE(over_limit(make(0, max + 1)));
  EXPECT_TRUE(over_limit(make(2, max - 1)));  // each kind is under the limit, the total is not
  EXPECT_TRUE(over_limit(make(max, 1)));
  EXPECT_FALSE(over_limit(make(0, max)));
  EXPECT_FALSE(over_limit(make(2, max - 2)));
}

// The verifier itself refuses a proof over more commitments than its generator
// tables cover, whoever the caller is.
TEST(TokenOutputLimit, BulletproofPlusVerifierBoundsCommitmentCount)
{
  const size_t n = TX_BULLETPROOF_PLUS_MAX_OUTPUTS;
  std::vector<uint64_t> amounts(n, 1);
  rct::keyV masks(n);
  for (auto& m : masks) m = rct::skGen();
  auto proof = rct::bulletproof_plus_PROVE(amounts, masks);
  ASSERT_TRUE(rct::bulletproof_plus_VERIFY(proof));

  // One more commitment, with the extra round such a proof would declare.
  proof.V.push_back(proof.V.front());
  proof.L.push_back(proof.L.front());
  proof.R.push_back(proof.R.front());
  EXPECT_FALSE(rct::bulletproof_plus_VERIFY(proof));
}

// The weight of a pruned token tx must be computable: token inputs may come
// first, and token outputs do not count towards the native range proof.
TEST(TokenOutputLimit, PrunedWeightHandlesTokenInputsAndOutputs)
{
  transaction tx{};
  tx.version = txversion::v4_tx_types;
  tx.type = txtype::standard;
  tx.vin.emplace_back(txin_zy_input{{1, 2, 3}, {}});
  txin_to_key native_in{};
  native_in.key_offsets.assign(10, 1);
  tx.vin.emplace_back(native_in);
  for (size_t i = 0; i < 3; ++i) // pads the native proof to 4
    tx.vout.push_back(tx_out{0, txout_to_key{}});
  for (size_t i = 3; i < TX_BULLETPROOF_PLUS_MAX_OUTPUTS; ++i)
    tx.vout.push_back(tx_out{0, tx_out_zyphora{}});
  tx.output_unlock_times.resize(tx.vout.size());
  tx.rct_signatures.type = rct::RCTType::BulletproofPlus;
  tx.rct_signatures.ecdhInfo.resize(3);
  tx.rct_signatures.outPk.resize(3);
  tx.pruned = true;

  uint64_t weight = 0;
  ASSERT_NO_THROW(weight = get_pruned_transaction_weight(tx));
  EXPECT_NE(weight, std::numeric_limits<uint64_t>::max());
  EXPECT_GT(weight, serialization::dump_binary(tx).size());

  // More native outputs than the native proof allows is reported, not thrown.
  for (size_t i = 0; i < TX_BULLETPROOF_MAX_OUTPUTS; ++i)
    tx.vout.push_back(tx_out{0, txout_to_key{}});
  tx.output_unlock_times.resize(tx.vout.size());
  tx.rct_signatures.ecdhInfo.resize(3 + TX_BULLETPROOF_MAX_OUTPUTS);
  tx.rct_signatures.outPk.resize(3 + TX_BULLETPROOF_MAX_OUTPUTS);
  EXPECT_NO_THROW(weight = get_pruned_transaction_weight(tx));
  EXPECT_EQ(weight, std::numeric_limits<uint64_t>::max());
}

// M16 regression: an output's encrypted amount is written by the tx author
// and is never consensus-checked against the commitment, so any code that
// credits a decoded amount -- reserve proofs above all, where the author IS
// the prover -- must recompute C = amount*T + mask*G and compare it to the
// on-chain commitment. decode_zyphora_output is that shared gate; a hint
// that disagrees with the commitment must fail it.
TEST(TokenOutputDecode, ForgedEncryptedAmountFailsTheCommitmentCheck)
{
  crypto::key_derivation derivation{};
  ASSERT_TRUE(crypto::generate_key_derivation(rct::rct2pk(rct::scalarmultBase(rct::d2h(23))),
      rct::rct2sk(rct::d2h(19)), derivation));

  const size_t index = 1;
  const uint64_t real_amount = 5;            // what the commitment holds
  const uint64_t claimed_amount = 1'000'000; // what a dishonest prover reports
  const rct::key token_id = rct::scalarmultBase(rct::d2h(29));

  // Honest sender-side construction of the output.
  tx_out_zyphora out{};
  const rct::key r = zyphora_derivation_to_scalar(derivation, index, "token_blind");
  rct::key blinded;
  rct::addKeys(blinded, token_id, rct::scalarmultX(r));
  out.blinded_token_id = rct::rct2tid(blinded);
  const rct::key mask = zyphora_derivation_to_scalar(derivation, index, "amount_mask");
  out.amount_commitment = rct::rct2pk(rct::commitToken(mask, blinded, real_amount));
  uint64_t enc_mask_64;
  memcpy(&enc_mask_64, zyphora_derivation_to_scalar(derivation, index, "enc_amount").bytes,
      sizeof(enc_mask_64));
  out.encrypted_amount = real_amount ^ enc_mask_64;

  account_keys keys{};
  uint64_t amount = 0;
  crypto::token_id decoded_id{};
  rct::key amount_mask{}, blinding_mask{};
  ASSERT_TRUE(decode_zyphora_output(keys, out, derivation, index, amount, decoded_id,
      amount_mask, blinding_mask));
  EXPECT_EQ(amount, real_amount);
  EXPECT_EQ(decoded_id, rct::rct2tid(token_id));

  // The forgery: same on-chain commitment, inflated hint.
  out.encrypted_amount = claimed_amount ^ enc_mask_64;
  EXPECT_FALSE(decode_zyphora_output(keys, out, derivation, index, amount, decoded_id,
      amount_mask, blinding_mask));
}
} // namespace

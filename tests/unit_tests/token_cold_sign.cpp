// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// Cold-signing view of a token operation: wallet2::get_token_operation_details
// decodes the operation from the unsigned transaction's extra, and refuses a
// transaction whose type and operation disagree.

#include "gtest/gtest.h"

#include "wallet/wallet2.h"
#include "wallet/tx_construction_data.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/token_descriptor_operation_utils.h"

namespace
{
  using op_type = cryptonote::token_descriptor_operation_type;
  using cryptonote::txtype;

  class TokenColdSign : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);
      own_key = w.get_account().get_keys().m_account_address.m_spend_public_key;
      crypto::secret_key ignored;
      crypto::generate_keys(other_key, ignored);
      token_id.data[0] = 0x42;
    }

    cryptonote::tx_extra_token_descriptor_operation update_op(const crypto::public_key& owner) const
    {
      cryptonote::tx_extra_token_descriptor_operation op{};
      op.operation_type = op_type::update_token;
      op.fields = static_cast<uint8_t>(cryptonote::token_field_descriptor | cryptonote::token_field_token_id);
      op.token_id = token_id;
      op.descriptor.ticker = "TEST";
      op.descriptor.full_name = "Test Token";
      op.descriptor.total_max_supply = 1000;
      op.descriptor.meta_info = "new info";
      op.descriptor.owner = owner;
      return op;
    }

    cryptonote::tx_extra_token_descriptor_operation amount_op(op_type type, uint64_t amount) const
    {
      cryptonote::tx_extra_token_descriptor_operation op{};
      op.operation_type = type;
      op.fields = static_cast<uint8_t>(cryptonote::token_field_token_id | cryptonote::token_field_amount);
      op.token_id = token_id;
      op.amount = amount;
      return op;
    }

    static wallet::tx_construction_data make_cd(txtype type, const std::vector<cryptonote::tx_extra_token_descriptor_operation>& ops)
    {
      wallet::tx_construction_data cd{};
      cd.tx_type = type;
      for (const auto& op : ops)
        EXPECT_TRUE(cryptonote::add_token_descriptor_operation_to_tx_extra(cd.extra, op));
      return cd;
    }

    static bool any_line_contains(const std::vector<std::string>& lines, const std::string& text)
    {
      for (const auto& line : lines)
        if (line.find(text) != std::string::npos)
          return true;
      return false;
    }

    tools::wallet2 w;
    crypto::public_key own_key, other_key;
    crypto::token_id token_id{};
  };
}

TEST_F(TokenColdSign, StandardTxHasNoOperation)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::standard, {}), d, error)) << error;
  EXPECT_FALSE(d.present);
  EXPECT_TRUE(w.describe_token_operation(d).empty());
}

TEST_F(TokenColdSign, UpdateKeepingOwnerIsShownAsOwn)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::update_token, {update_op(own_key)}), d, error)) << error;
  ASSERT_TRUE(d.present);
  EXPECT_EQ(d.type, op_type::update_token);
  EXPECT_EQ(d.token_id, token_id);
  EXPECT_TRUE(d.owner_is_this_wallet);
  const auto lines = w.describe_token_operation(d);
  EXPECT_TRUE(any_line_contains(lines, tools::type_to_hex(token_id)));
  EXPECT_TRUE(any_line_contains(lines, "new info"));
  EXPECT_FALSE(any_line_contains(lines, "TRANSFERS OWNERSHIP"));
}

TEST_F(TokenColdSign, UpdateChangingOwnerIsFlagged)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::update_token, {update_op(other_key)}), d, error)) << error;
  ASSERT_TRUE(d.present);
  EXPECT_FALSE(d.owner_is_this_wallet);
  const auto lines = w.describe_token_operation(d);
  EXPECT_TRUE(any_line_contains(lines, "TRANSFERS OWNERSHIP"));
  EXPECT_TRUE(any_line_contains(lines, tools::type_to_hex(other_key)));
}

TEST_F(TokenColdSign, MintAndBurnShowAmountAndTokenId)
{
  for (const auto& [type, op] : {std::pair{txtype::mint_token, op_type::mint_token}, std::pair{txtype::burn_token, op_type::burn_token}})
  {
    tools::wallet2::token_operation_details d;
    std::string error;
    ASSERT_TRUE(w.get_token_operation_details(make_cd(type, {amount_op(op, 123456)}), d, error)) << error;
    ASSERT_TRUE(d.present);
    EXPECT_TRUE(d.has_amount);
    EXPECT_EQ(d.amount, 123456u);
    EXPECT_EQ(d.token_id, token_id);
    // the wallet has not scanned this token's registration: the amount is shown raw
    EXPECT_FALSE(d.decimal_point.has_value());
    const auto lines = w.describe_token_operation(d);
    EXPECT_TRUE(any_line_contains(lines, "123456"));
    EXPECT_TRUE(any_line_contains(lines, tools::type_to_hex(token_id)));
  }
}

TEST_F(TokenColdSign, RegistrationShowsDescriptor)
{
  cryptonote::tx_extra_token_descriptor_operation op{};
  op.operation_type = op_type::register_token;
  op.fields = static_cast<uint8_t>(cryptonote::token_field_descriptor | cryptonote::token_field_token_id_salt);
  op.token_id_salt = 7;
  op.descriptor.ticker = "TEST";
  op.descriptor.full_name = "Test Token";
  op.descriptor.decimal_point = 2;
  op.descriptor.total_max_supply = 100000;
  op.descriptor.current_supply = 1000;
  op.descriptor.owner = own_key;

  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::register_privacy_token, {op}), d, error)) << error;
  ASSERT_TRUE(d.present);
  EXPECT_EQ(d.token_id, cryptonote::get_or_calculate_token_id(op));
  EXPECT_EQ(d.amount, 1000u);
  ASSERT_TRUE(d.decimal_point.has_value());
  EXPECT_EQ(*d.decimal_point, 2);
  EXPECT_TRUE(d.owner_is_this_wallet);
  EXPECT_TRUE(any_line_contains(w.describe_token_operation(d), "TEST"));
}

TEST_F(TokenColdSign, RefusesTypeAndOperationMismatch)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  // declared as an update, carries a mint
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {amount_op(op_type::mint_token, 5)}), d, error));
  EXPECT_FALSE(error.empty());
  // declared as a mint, carries an update
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::mint_token, {update_op(other_key)}), d, error));
}

TEST_F(TokenColdSign, RefusesOperationInNonTokenTx)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::standard, {update_op(other_key)}), d, error));
  EXPECT_FALSE(error.empty());
}

TEST_F(TokenColdSign, RefusesTokenTxWithoutExactlyOneOperation)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {}), d, error));
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {update_op(own_key), update_op(other_key)}), d, error));
}

TEST_F(TokenColdSign, RefusesOperationMissingItsFields)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  auto op = amount_op(op_type::mint_token, 5);
  op.fields = static_cast<uint8_t>(cryptonote::token_field_token_id); // no amount
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::mint_token, {op}), d, error));
  auto upd = update_op(own_key);
  upd.fields = static_cast<uint8_t>(cryptonote::token_field_token_id); // no descriptor
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {upd}), d, error));
}

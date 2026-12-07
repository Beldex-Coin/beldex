#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include "common/fs.h"
#include "tx_extra.h"

namespace cryptonote
{
  // Consensus bounds on a token descriptor. These are enforced by
  // validate_token_descriptor_for_registration, which runs inside
  // apply_token_operation_to_state -- changing any of them is a hardfork.
  inline constexpr uint8_t  TOKEN_DESCRIPTOR_VERSION    = 1;
  inline constexpr size_t   TOKEN_TICKER_MAX_LENGTH     = 14;
  inline constexpr size_t   TOKEN_FULL_NAME_MAX_LENGTH  = 64;   // N-4
  inline constexpr size_t   TOKEN_META_INFO_MAX_LENGTH  = 4096;
  inline constexpr uint8_t  TOKEN_MAX_DECIMAL_POINT     = 18;

  enum class token_descriptor_json_mode
  {
    registration,
    update,
  };

  // A token owner key must be usable as a Schnorr verification key: a
  // canonical ed25519 encoding of a point in the prime-order subgroup, not
  // null and not the identity. A degenerate key (identity, small order,
  // torsion component) would make the ownership signature forgeable, and a
  // typo'd byte string that is not even a curve point could never sign at all,
  // locking the token forever.
  bool token_owner_key_ok(const crypto::public_key& owner, std::string& error);
  bool token_ticker_valid(std::string_view ticker);

  // How to report a descriptor text field (ticker, full_name, meta_info) that
  // has not been validated, e.g. one read from a transaction's extra data.
  // Returns {key, value} when the value is valid UTF-8, and {key + "_hex", hex
  // of the value} otherwise, so that arbitrary bytes never reach a JSON string.
  std::pair<std::string, std::string> token_text_field_for_json(std::string_view key, std::string_view value);

  bool validate_token_descriptor_for_registration(const token_descriptor_base& descriptor, std::string& error);
  bool load_token_descriptor_from_json(std::string_view data, token_descriptor_base& descriptor, std::string& error, token_descriptor_json_mode mode = token_descriptor_json_mode::registration);
  bool load_token_descriptor_from_json_file(const fs::path& filename, token_descriptor_base& descriptor, std::string& error, token_descriptor_json_mode mode = token_descriptor_json_mode::registration);
}

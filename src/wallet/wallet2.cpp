// Copyright (c) 2014-2018, The Monero Project
// Copyright (c)      2018, The Beldex Project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include <iterator>
#include <numeric>
#include <tuple>
#include <optional>
#include <mutex>
#include <fmt/core.h>
#include <boost/format.hpp>
#include <type_traits>
#include <cpr/parameters.h>
#include <oxenc/base64.h>
#include <oxenc/endian.h>
#include "common/password.h"
#include "common/string_util.h"
#include "cryptonote_basic/tx_extra.h"
#include "cryptonote_basic/token_descriptor_operation_utils.h"
#include "cryptonote_core/beldex_name_system.h"
#include "common/rules.h"
#include "cryptonote_config.h"
#include "cryptonote_core/tx_sanity_check.h"
#include "wallet/wallet_errors.h"
#include "wallet2.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "rpc/core_rpc_server_commands_defs.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/hardfork.h"
#include "multisig/multisig.h"
#include "common/boost_serialization_helper.h"
#include "common/command_line.h"
#include "common/threadpool.h"
#include "epee/scope_leaver.h"
#include "crypto/crypto.h"
#include "serialization/binary_utils.h"
#include "serialization/string.h"
#include "serialization/boost_std_variant.h"
#include "cryptonote_basic/blobdatatype.h"
#include "mnemonics/electrum-words.h"
#include "common/i18n.h"
#include "common/util.h"
#include "common/file.h"
#include "common/apply_permutation.h"
#include "rapidjson/document.h"
#include "rapidjson/writer.h"
#include "rapidjson/stringbuffer.h"
#include "common/json_util.h"
#include "epee/memwipe.h"
#include "common/base58.h"
#include "common/combinator.h"
#include "common/notify.h"
#include "common/perf_timer.h"
#include "common/hex.h"
#include "ringct/rctSigs.h"
#include "crypto/token_proofs.h"
#include "ringdb.h"
#include "device/device_cold.hpp"
#ifdef DEVICE_TREZOR_READY
#include "device_trezor/device_trezor.hpp"
#endif

#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/master_node_rules.h"
#include "common/beldex.h"
#include "common/beldex_integration_test_hooks.h"
#include "beldex_economy.h"

extern "C"
{
#include "crypto/keccak.h"
#include "crypto/crypto-ops.h"
#include <sodium.h>
}

using namespace crypto;
using namespace cryptonote;

namespace string_tools = epee::string_tools;

#undef BELDEX_DEFAULT_LOG_CATEGORY
#define BELDEX_DEFAULT_LOG_CATEGORY "wallet.wallet2"

static const std::string BACKGROUND_WALLET_SUFFIX = ".background";

namespace {

  struct token_bucket
  {
    crypto::token_id token_id;
    uint32_t subaddr_minor;
    std::vector<size_t> outputs;
  };

  constexpr std::string_view UNSIGNED_TX_PREFIX = "Beldex unsigned tx set\004"sv;
  constexpr std::string_view SIGNED_TX_PREFIX = "Beldex signed tx set\004"sv;
  constexpr std::string_view MULTISIG_UNSIGNED_TX_PREFIX = "Beldex multisig unsigned tx set\001"sv;

  constexpr std::string_view UNSIGNED_TX_PREFIX_NOVER = UNSIGNED_TX_PREFIX.substr(0, UNSIGNED_TX_PREFIX.size()-1);
  constexpr std::string_view SIGNED_TX_PREFIX_NOVER = SIGNED_TX_PREFIX.substr(0, SIGNED_TX_PREFIX.size()-1);
  constexpr std::string_view MULTISIG_UNSIGNED_TX_PREFIX_NOVER = MULTISIG_UNSIGNED_TX_PREFIX.substr(0, MULTISIG_UNSIGNED_TX_PREFIX.size()-1);

  constexpr float RECENT_OUTPUT_RATIO = 0.5f; // 50% of outputs are from the recent zone
  constexpr float RECENT_OUTPUT_DAYS = 1.8f; // last 1.8 day makes up the recent zone (taken from monerolink.pdf, Miller et al)
  constexpr time_t RECENT_OUTPUT_ZONE = RECENT_OUTPUT_DAYS * 86400;
  constexpr uint64_t RECENT_OUTPUT_BLOCKS = RECENT_OUTPUT_DAYS * BLOCKS_PER_DAY;

  constexpr uint64_t FEE_ESTIMATE_GRACE_BLOCKS = 10; // estimate fee valid for that many blocks

  constexpr float SECOND_OUTPUT_RELATEDNESS_THRESHOLD = 0.0f;

  constexpr std::string_view KEY_IMAGE_EXPORT_FILE_MAGIC = "Beldex key image export\002"sv;
  constexpr std::string_view MULTISIG_EXPORT_FILE_MAGIC = "Beldex multisig export\001"sv;
  constexpr std::string_view OUTPUT_EXPORT_FILE_MAGIC = "Beldex output export\003"sv;

  constexpr uint64_t SEGREGATION_FORK_HEIGHT = 99999999;
  constexpr uint64_t SEGREGATION_FORK_VICINITY = 1500; // blocks

  constexpr uint64_t FIRST_REFRESH_GRANULARITY = 1024;

  constexpr double GAMMA_SHAPE = 19.28;
  constexpr double GAMMA_SCALE = 1/1.61;

  constexpr uint32_t DEFAULT_MIN_OUTPUT_COUNT = 5;
  constexpr uint64_t DEFAULT_MIN_OUTPUT_VALUE = 2 * beldex::COIN;

  constexpr auto DEFAULT_INACTIVITY_LOCK_TIMEOUT = 10min;

  constexpr hf IGNORE_LONG_PAYMENT_ID_FROM_BLOCK_VERSION = hf::hf12_security_signature;

  constexpr std::string_view SIG_MAGIC = "SigV1"sv;
  constexpr std::string_view MULTISIG_MAGIC = "MultisigV1"sv;
  constexpr std::string_view MULTISIG_SIGNATURE_MAGIC = "SigMultisigPkV1"sv;
  constexpr std::string_view MULTISIG_EXTRA_INFO_MAGIC = "MultisigxV1"sv;
  constexpr std::string_view SPEND_PROOF_MAGIC = "SpendProofV1"sv;
  constexpr std::string_view OUTBOUND_PROOF_MAGIC = "OutProofV1"sv;
  constexpr std::string_view INBOUND_PROOF_MAGIC = "InProofV1"sv;
  constexpr std::string_view RESERVE_PROOF_MAGIC = "ReserveProofV1"sv;

  // used to target a given block weight (additional outputs may be added on top to build fee)
  constexpr uint64_t tx_weight_target(uint64_t bytes) { return bytes*2/3; }

  std::string get_default_ringdb_path()
  {
    // remove .beldex, replace with .shared-ringdb
    return tools::get_default_data_dir().replace_filename(".shared-ringdb").u8string();
  }

  std::string pack_multisignature_keys(const std::vector<crypto::public_key>& keys, const crypto::secret_key& signer_secret_key)
  {
    std::string data;
    crypto::public_key signer;
    CHECK_AND_ASSERT_THROW_MES(crypto::secret_key_to_public_key(signer_secret_key, signer), "Failed to derive public spend key");
    data += std::string((const char *)&signer, sizeof(crypto::public_key));

    for (const auto &key: keys)
    {
      data += std::string((const char *)&key, sizeof(crypto::public_key));
    }

    data.resize(data.size() + sizeof(crypto::signature));

    crypto::hash hash;
    crypto::cn_fast_hash(data.data(), data.size() - sizeof(crypto::signature), hash);
    crypto::signature &signature = *(crypto::signature*)&data[data.size() - sizeof(crypto::signature)];
    crypto::generate_signature(hash, signer, signer_secret_key, signature);

    return std::string{MULTISIG_EXTRA_INFO_MAGIC} + tools::base58::encode(data);
  }

  std::vector<crypto::public_key> secret_keys_to_public_keys(const std::vector<crypto::secret_key>& keys)
  {
    std::vector<crypto::public_key> public_keys;
    public_keys.reserve(keys.size());

    std::transform(keys.begin(), keys.end(), std::back_inserter(public_keys), [] (const crypto::secret_key& k) -> crypto::public_key {
      crypto::public_key p;
      CHECK_AND_ASSERT_THROW_MES(crypto::secret_key_to_public_key(k, p), "Failed to derive public spend key");
      return p;
    });

    return public_keys;
  }

  bool keys_intersect(const std::unordered_set<crypto::public_key>& s1, const std::unordered_set<crypto::public_key>& s2)
  {
    if (s1.empty() || s2.empty())
      return false;

    for (const auto& e: s1)
    {
      if (s2.find(e) != s2.end())
        return true;
    }

    return false;
  }

  // std::string get_text_reason(const nlohmann::json& res, cryptonote::transaction const *tx, bool flash)
  // {
  //   if (flash) {
  //     return res["reason"].get<std::string>();
  //   }
  //   else {
  //     std::ostringstream os;

  //     const auto tvc = res["tvc"];
  //     if (auto got = tvc.find("m_verbose_error"); got != tvc.end()) os << res["tvc"]["m_verbose_error"].get<std::string_view>() << "\n";
  //     if (auto got = tvc.find("m_verifivation_failed"); got != tvc.end()) os << "Verification failed, connection should be dropped, "; //bad tx, should drop connection
  //     if (auto got = tvc.find("m_verifivation_impossible"); got != tvc.end()) os << "Verification impossible, related to alt chain, "; //the transaction is related with an alternative blockchain
  //     if (auto got = tvc.find("m_should_be_relayed"); got == tvc.end()) os << "TX should NOT be relayed, ";
  //     if (auto got = tvc.find("m_added_to_pool"); got != tvc.end()) os << "TX added to pool, ";
  //     if (auto got = tvc.find("m_low_mixin"); got != tvc.end()) os << "Insufficient mixin, ";
  //     if (auto got = tvc.find("m_double_spend"); got != tvc.end()) os << "Double spend TX, ";
  //     if (auto got = tvc.find("m_invalid_input"); got != tvc.end()) os << "Invalid inputs, ";
  //     if (auto got = tvc.find("m_invalid_output"); got != tvc.end()) os << "Invalid outputs, ";
  //     if (auto got = tvc.find("m_too_few_outputs"); got != tvc.end()) os << "Need at least 2 outputs, ";
  //     if (auto got = tvc.find("m_too_big"); got != tvc.end()) os << "TX too big, ";
  //     if (auto got = tvc.find("m_overspend"); got != tvc.end()) os << "Overspend, ";
  //     if (auto got = tvc.find("m_fee_too_low"); got != tvc.end()) os << "Fee too low, ";
  //     if (auto got = tvc.find("m_invalid_version"); got != tvc.end()) os << "TX has invalid version, ";
  //     if (auto got = tvc.find("m_invalid_type"); got != tvc.end()) os << "TX has invalid type, ";
  //     if (auto got = tvc.find("m_key_image_locked_by_mnode"); got != tvc.end()) os << "Key image is locked by master node, ";
  //     if (auto got = tvc.find("m_key_image_blacklisted"); got != tvc.end()) os << "Key image is blacklisted on the master node network, ";

  //     const auto m_vote_ctx = tvc["m_vote_ctx"];
  //     if (auto got = m_vote_ctx.find("m_validator_index_out_of_bounds"); got != m_vote_ctx.end()) os << "Validator index out of bounds";
  //     if (auto got = m_vote_ctx.find("m_signature_not_valid"); got != m_vote_ctx.end()) os << "Signature not valid, ";
  //     if (auto got = m_vote_ctx.find("m_added_to_pool"); got != m_vote_ctx.end()) os << "Added to pool, ";
  //     if (auto got = m_vote_ctx.find("m_not_enough_votes"); got != m_vote_ctx.end()) os << "Not enough votes, ";
  //     if (auto got = m_vote_ctx.find("m_incorrect_voting_group"); got != m_vote_ctx.end()) os << "Incorrect voting group specified,";
  //     if (auto got = m_vote_ctx.find("m_votes_not_sorted"); got != m_vote_ctx.end()) os << "Votes are not stored in ascending order";

  //     if (tx)
  //       os << "TX Version: " << tx->version << ", Type: " << tx->type;

  //     std::string buf = os.str();
  //     if (buf.size() >= 2 && buf[buf.size() - 2] == ',')
  //       buf.resize(buf.size() - 2);

  //     return buf;
  //   }
  // }

  size_t get_num_outputs(const std::vector<cryptonote::tx_destination_entry> &dsts, const std::vector<tools::wallet2::transfer_details> &transfers, const std::vector<size_t> &selected_transfers, const beldex_construct_tx_params& tx_params)
  {
    size_t outputs = dsts.size();
    uint64_t needed_money = 0;
    for (const auto& dt: dsts)
      needed_money += dt.amount;
    uint64_t found_money = 0;
    for(size_t idx: selected_transfers)
      found_money += transfers[idx].amount();
    if (found_money != needed_money)
      ++outputs; // change
    if (outputs < ((tx_params.tx_type == cryptonote::txtype::beldex_name_system || tx_params.tx_type == cryptonote::txtype::coin_burn) ? 1 : 2))
      ++outputs; // extra 0 dummy output
    return outputs;
  }

  // Counts the HF22 privacy-token inputs and outputs a candidate tx will
  // carry, for the token-aware part of the size/weight estimate. Token
  // outputs include one change output per distinct token spent, since
  // transfer_selected_rct adds a token change output for every token with
  // input/output imbalance.
  std::pair<size_t, size_t> count_token_inputs_outputs(
      const std::vector<tools::wallet2::transfer_details> &transfers,
      const std::vector<size_t> &selected_transfers,
      const std::vector<cryptonote::tx_destination_entry> &dsts)
  {
    size_t token_inputs = 0;
    std::unordered_set<crypto::token_id> spent_tokens;
    for (size_t idx: selected_transfers)
    {
      const crypto::token_id token_id = transfers[idx].get_token_id();
      if (token_id != crypto::null_tid)
      {
        ++token_inputs;
        spent_tokens.insert(token_id);
      }
    }
    size_t token_outputs = spent_tokens.size(); // token change outputs
    for (const auto &dt: dsts)
      if (dt.token_id != crypto::null_tid)
        ++token_outputs;
    return {token_inputs, token_outputs};
  }

// Create on-demand to prevent static initialization order fiasco issues.
struct options {
  const command_line::arg_descriptor<std::string> daemon_address = {"daemon-address", tools::wallet2::tr("Use beldexd RPC at [http://]<host>[:<port>]"), ""};
  const command_line::arg_descriptor<std::string> daemon_login = {"daemon-login", tools::wallet2::tr("Specify username[:password] for daemon RPC client"), "", true};
  const command_line::arg_descriptor<std::string> proxy = {"proxy", tools::wallet2::tr("Use socks proxy at [socks4a://]<ip>:<port> for daemon connections"), "", true};
  const command_line::arg_descriptor<bool> trusted_daemon = {"trusted-daemon", tools::wallet2::tr("Enable commands which rely on a trusted daemon"), false};
  const command_line::arg_descriptor<bool> untrusted_daemon = {"untrusted-daemon", tools::wallet2::tr("Disable commands which rely on a trusted daemon"), false};
  const command_line::arg_descriptor<std::string> daemon_ssl_private_key = {"daemon-ssl-private-key", tools::wallet2::tr("Path to a PEM format private key for HTTPS client authentication"), ""};
  const command_line::arg_descriptor<std::string> daemon_ssl_certificate = {"daemon-ssl-certificate", tools::wallet2::tr("Path to a PEM format certificate for HTTPS client authentication"), ""};
  const command_line::arg_descriptor<std::string> daemon_ssl_ca_certificates = {"daemon-ssl-ca-certificates", tools::wallet2::tr("Path to a CA certificate bundle to use to verify the remote node's HTTPS certificate instead of using your operating system CAs.")};
  const command_line::arg_descriptor<bool> daemon_ssl_allow_any_cert = {"daemon-ssl-allow-any-cert", tools::wallet2::tr("Make the HTTPS connection insecure by allowing any SSL certificate from the daemon."), false};

  // Deprecated and not listed in --help
  const command_line::arg_descriptor<std::string> daemon_host = {"daemon-host", tools::wallet2::tr("Deprecated. Use --daemon-address instead"), ""};
  const command_line::arg_descriptor<int> daemon_port = {"daemon-port", tools::wallet2::tr("Deprecated. Use --daemon-address instead"), 0};
  const command_line::arg_descriptor<std::string> daemon_ssl = {"daemon-ssl", tools::wallet2::tr("Deprecated. Use --daemon-address https://... instead"), ""};

  const command_line::arg_descriptor<std::string> password = {"password", tools::wallet2::tr("Wallet password (escape/quote as needed)"), "", true};
  const command_line::arg_descriptor<std::string> password_file = {"password-file", tools::wallet2::tr("Wallet password file"), "", true};

  const command_line::arg_descriptor<bool> testnet = {"testnet", tools::wallet2::tr("For testnet. Daemon must also be launched with --testnet flag"), false};
  const command_line::arg_descriptor<bool> devnet = {"devnet", tools::wallet2::tr("For devnet. Daemon must also be launched with --devnet flag"), false};
  const command_line::arg_descriptor<bool> regtest = {"regtest", tools::wallet2::tr("For regression testing. Daemon must also be launched with --regtest flag"), false};
  const command_line::arg_descriptor<bool> disable_rpc_long_poll = {"disable-rpc-long-poll", tools::wallet2::tr("Disable TX pool long polling functionality for instantaneous TX detection"), false};

  const command_line::arg_descriptor<std::string, false, true, 3> shared_ringdb_dir = {
    "shared-ringdb-dir", tools::wallet2::tr("Set shared ring database path"),
    get_default_ringdb_path(),
    {{ &testnet, &devnet, &regtest }},
    [](std::array<bool, 3> test_dev_fake, bool defaulted, std::string val)->std::string {
      if (test_dev_fake[0])
        return (fs::u8path(val) / "testnet").u8string();
      else if (test_dev_fake[1])
        return (fs::u8path(val) / "devnet").u8string();
      else if (test_dev_fake[2])
        return (fs::u8path(val) / "fake").u8string();
      return val;
    }
  };
  const command_line::arg_descriptor<uint64_t> kdf_rounds = {"kdf-rounds", tools::wallet2::tr("Number of rounds for the key derivation function"), 1};
  const command_line::arg_descriptor<std::string> hw_device = {"hw-device", tools::wallet2::tr("HW device to use"), ""};
  const command_line::arg_descriptor<std::string> hw_device_address = {"hw-device-address", tools::wallet2::tr("HW device address, if required"), ""};
  const command_line::arg_descriptor<std::string> hw_device_derivation_path = {"hw-device-deriv-path", tools::wallet2::tr("HW device wallet derivation path (e.g., SLIP-10)"), ""};
  const command_line::arg_descriptor<std::string> tx_notify = { "tx-notify" , "Run a program for each new incoming transaction, '%s' will be replaced by the transaction hash" , "" };
  const command_line::arg_descriptor<bool> offline = {"offline", tools::wallet2::tr("Do not connect to a daemon"), false};
  const command_line::arg_descriptor<std::string> extra_entropy = {"extra-entropy", tools::wallet2::tr("File containing extra entropy to initialize the PRNG (any data, aim for 256 bits of entropy to be useful, wihch typically means more than 256 bits of data)")};
};

void do_prepare_file_names(const fs::path& file_path, fs::path& keys_file, fs::path& wallet_file, fs::path &mms_file)
{
  keys_file = file_path;
  wallet_file = file_path;

  if (keys_file.extension() == ".keys") // provided keys file name
    wallet_file.replace_extension();
  else // provided wallet file name
    keys_file += ".keys";

  (mms_file = keys_file).replace_extension(".mms");
}

uint64_t calculate_fee_from_weight(byte_and_output_fees base_fees, uint64_t weight, uint64_t outputs, uint64_t fee_percent, uint64_t fee_fixed, uint64_t fee_quantization_mask)
{
  uint64_t fee = (weight * base_fees.first + outputs * base_fees.second) * fee_percent / 100;
  LOG_PRINT_L1("fee(calculate_fee_from_weight) for rct tx: " << fee);
  fee = (fee + fee_quantization_mask - 1) / fee_quantization_mask * fee_quantization_mask + fee_fixed;
  LOG_PRINT_L1("fee(calculate_fee_from_weight(AFTER)) for rct tx: " << fee);
  return fee;
}

std::string get_weight_string(size_t weight)
{
  return std::to_string(weight) + " weight";
}

std::string get_weight_string(const cryptonote::transaction &tx, size_t blob_size)
{
  return get_weight_string(get_transaction_weight(tx, blob_size));
}

static const std::regex protocol_re{R"(^([a-zA-Z][a-zA-Z0-9+.-]*):)"};

std::unique_ptr<tools::wallet2> make_basic(const boost::program_options::variables_map& vm, bool unattended, const options& opts, const std::function<std::optional<tools::password_container>(const char *, bool)> &password_prompter)
{
  const bool testnet = command_line::get_arg(vm, opts.testnet);
  const bool devnet = command_line::get_arg(vm, opts.devnet);
  const bool fakenet = command_line::get_arg(vm, opts.regtest);
  network_type nettype = testnet ? network_type::TESTNET : devnet ? network_type::DEVNET : fakenet ? network_type::FAKECHAIN : network_type::MAINNET;

  THROW_WALLET_EXCEPTION_IF(testnet + devnet + fakenet > 1, tools::error::wallet_internal_error, "At most one of --testnet, --devnet, or --regtest may be specified");

  const uint64_t kdf_rounds = command_line::get_arg(vm, opts.kdf_rounds);
  THROW_WALLET_EXCEPTION_IF(kdf_rounds == 0, tools::error::wallet_internal_error, "KDF rounds must not be 0");

  const bool use_proxy = command_line::has_arg(vm, opts.proxy);
  auto daemon_address = command_line::get_arg(vm, opts.daemon_address);
  // Deprecated:
  auto daemon_host = command_line::get_arg(vm, opts.daemon_host);
  auto daemon_port = command_line::get_arg(vm, opts.daemon_port);

  auto device_name = command_line::get_arg(vm, opts.hw_device);
  auto device_addr = command_line::get_arg(vm, opts.hw_device_address);
  auto device_derivation_path = command_line::get_arg(vm, opts.hw_device_derivation_path);

  THROW_WALLET_EXCEPTION_IF(!daemon_address.empty() && (!daemon_host.empty() || 0 != daemon_port),
      tools::error::wallet_internal_error, tools::wallet2::tr("--daemon-host/--daemon-port options are deprecated and cannot be combined with --daemon-address"));

  std::optional<tools::login> login;
  if (command_line::has_arg(vm, opts.daemon_login))
  {
    login = tools::login::parse(
      command_line::get_arg(vm, opts.daemon_login), false, [password_prompter](bool verify) {
        if (!password_prompter)
        {
          MERROR("Password needed without prompt function");
          return std::optional<tools::password_container>();
        }
        return password_prompter("Daemon client password", verify);
      }
    );
    if (!login)
      return nullptr;
  }

  // if no daemon settings are given and we have a previous one, reuse that one
  if (command_line::is_arg_defaulted(vm, opts.daemon_host) && command_line::is_arg_defaulted(vm, opts.daemon_port) && command_line::is_arg_defaulted(vm, opts.daemon_address))
    daemon_address = tools::wallet2::get_default_daemon_address();

  if (daemon_address.empty())
  {
    daemon_address = (daemon_host.empty() ? "localhost" : daemon_host) + ':' +
      std::to_string(daemon_port > 0 ? daemon_port : get_config(nettype).RPC_DEFAULT_PORT);
  }

  // Deprecated --daemon-ssl option: prepend https:// if there is no protocol on the daemon address
  if (command_line::get_arg(vm, opts.daemon_ssl) == "enabled") {
    THROW_WALLET_EXCEPTION_IF(tools::starts_with(daemon_address, "http://"), tools::error::wallet_internal_error,
        "Deprecated --daemon-ssl=enabled option conflicts with http://... daemon URL");
    if (!std::regex_search(daemon_address, protocol_re))
      daemon_address.insert(0, "https://"sv);
  }

  std::string proxy;
  if (use_proxy)
  {
    proxy = command_line::get_arg(vm, opts.proxy);
    try {
      rpc::http_client::parse_url(proxy);
    } catch (const std::exception& e) {
      THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, "Failed to parse proxy address: "s + e.what());
    }
  }

  bool trusted_daemon = false;
  try {
    auto [proto, host, port, url] = rpc::http_client::parse_url(daemon_address);
    trusted_daemon = tools::is_local_address(host);
  } catch (const std::exception& e) {
    THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("Invalid daemon address ") + "'"s + daemon_address + "': " + e.what());
  }

  THROW_WALLET_EXCEPTION_IF(!command_line::is_arg_defaulted(vm, opts.trusted_daemon) && !command_line::is_arg_defaulted(vm, opts.untrusted_daemon),
    tools::error::wallet_internal_error, tools::wallet2::tr("--trusted-daemon and --untrusted-daemon cannot both be specified"));
  if (!command_line::is_arg_defaulted(vm, opts.trusted_daemon) || !command_line::is_arg_defaulted(vm, opts.untrusted_daemon))
    trusted_daemon = command_line::get_arg(vm, opts.trusted_daemon) && !command_line::get_arg(vm, opts.untrusted_daemon);
  else if (trusted_daemon)
    MINFO(tools::wallet2::tr("Daemon is local, assuming trusted"));

  auto wallet = std::make_unique<tools::wallet2>(nettype, kdf_rounds, unattended);
  wallet->init(std::move(daemon_address), std::move(login), std::move(proxy), 0, trusted_daemon);
  auto ringdb_path = fs::u8path(command_line::get_arg(vm, opts.shared_ringdb_dir));
  wallet->set_ring_database(ringdb_path);
  wallet->get_message_store().set_options(vm);
  wallet->device_name(device_name);
  wallet->device_address(device_addr);
  wallet->device_derivation_path(device_derivation_path);
  wallet->m_long_poll_disabled = command_line::get_arg(vm, opts.disable_rpc_long_poll);
  wallet->m_http_client.set_https_client_cert(command_line::get_arg(vm, opts.daemon_ssl_certificate), command_line::get_arg(vm, opts.daemon_ssl_private_key));
  wallet->m_http_client.set_insecure_https(command_line::get_arg(vm, opts.daemon_ssl_allow_any_cert));
  wallet->m_http_client.set_https_cainfo(command_line::get_arg(vm, opts.daemon_ssl_ca_certificates));

  if (command_line::get_arg(vm, opts.offline))
    wallet->set_offline();

  const std::string extra_entropy = command_line::get_arg(vm, opts.extra_entropy);
  if (!extra_entropy.empty())
  {
    std::string data;
    THROW_WALLET_EXCEPTION_IF(!tools::slurp_file(fs::u8path(extra_entropy), data),
        tools::error::wallet_internal_error, "Failed to load extra entropy from " + extra_entropy);
    add_extra_entropy_thread_safe(data.data(), data.size());
  }

  try
  {
    if (!command_line::is_arg_defaulted(vm, opts.tx_notify))
      wallet->set_tx_notify(std::make_shared<tools::Notify>(command_line::get_arg(vm, opts.tx_notify)));
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to parse tx notify spec");
  }

  return wallet;
}

std::optional<tools::password_container> get_password(const boost::program_options::variables_map& vm, const options& opts, const std::function<std::optional<tools::password_container>(const char*, bool)> &password_prompter, const bool verify)
{
  if (command_line::has_arg(vm, opts.password) && command_line::has_arg(vm, opts.password_file))
  {
    THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("can't specify more than one of --password and --password-file"));
  }

  if (command_line::has_arg(vm, opts.password))
  {
    return tools::password_container{command_line::get_arg(vm, opts.password)};
  }

  if (command_line::has_arg(vm, opts.password_file))
  {
    std::string password;
    bool r = tools::slurp_file(fs::u8path(command_line::get_arg(vm, opts.password_file)), password);
    THROW_WALLET_EXCEPTION_IF(!r, tools::error::wallet_internal_error, tools::wallet2::tr("the password file specified could not be read"));

    // Remove line breaks the user might have inserted
    while (!password.empty() && (password.back() == '\r' || password.back() == '\n'))
      password.pop_back();
    return {tools::password_container{std::move(password)}};
  }

  THROW_WALLET_EXCEPTION_IF(!password_prompter, tools::error::wallet_internal_error, tools::wallet2::tr("no password specified; use --prompt-for-password to prompt for a password"));

  return password_prompter(verify ? tools::wallet2::tr("Enter a new password for the wallet") : tools::wallet2::tr("Wallet password"), verify);
}

std::pair<std::unique_ptr<tools::wallet2>, tools::password_container> generate_from_json(const fs::path& json_file, const boost::program_options::variables_map& vm, bool unattended, const options& opts, const std::function<std::optional<tools::password_container>(const char *, bool)> &password_prompter)
{
  const bool testnet = command_line::get_arg(vm, opts.testnet);
  const bool devnet = command_line::get_arg(vm, opts.devnet);
  const network_type nettype = testnet ? network_type::TESTNET : devnet ? network_type::DEVNET : network_type::MAINNET;

  /* GET_FIELD_FROM_JSON_RETURN_ON_ERROR Is a generic macro that can return
  false. Gcc will coerce this into unique_ptr(nullptr), but clang correctly
  fails. This large wrapper is for the use of that macro */
  std::unique_ptr<tools::wallet2> wallet;
  epee::wipeable_string password;
  const auto do_generate = [&]() -> bool {
    std::string buf;
    if (!tools::slurp_file(json_file, buf)) {
      THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, std::string(tools::wallet2::tr("Failed to load file ")) + json_file.u8string());
      return false;
    }

    rapidjson::Document json;
    if (json.Parse(buf.c_str()).HasParseError()) {
      THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("Failed to parse JSON"));
      return false;
    }

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, version, unsigned, Uint, true, 0);
    const int current_version = 1;
    THROW_WALLET_EXCEPTION_IF(field_version > current_version, tools::error::wallet_internal_error,
      ((boost::format(tools::wallet2::tr("Version %u too new, we can only grok up to %u")) % field_version % current_version)).str());

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, filename, std::string, String, true, std::string());

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, scan_from_height, uint64_t, Uint64, false, 0);
    const bool recover = true;

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, password, std::string, String, false, std::string());

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, viewkey, std::string, String, false, std::string());
    crypto::secret_key viewkey;
    if (field_viewkey_found)
    {
      if(!tools::hex_to_type(field_viewkey, viewkey))
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to parse view key secret key"));
      crypto::public_key pkey;
      if (viewkey == crypto::null_skey)
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("view secret key may not be all zeroes"));
      if (!crypto::secret_key_to_public_key(viewkey, pkey)) {
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to verify view key secret key"));
      }
    }

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, spendkey, std::string, String, false, std::string());
    crypto::secret_key spendkey;
    if (field_spendkey_found)
    {
      if(!tools::hex_to_type(field_spendkey, spendkey))
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to parse spend key secret key"));
      crypto::public_key pkey;
      if (spendkey == crypto::null_skey)
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("spend secret key may not be all zeroes"));
      if (!crypto::secret_key_to_public_key(spendkey, pkey)) {
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to verify spend key secret key"));
      }
    }

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, seed, std::string, String, false, std::string());
    std::string old_language;
    crypto::secret_key recovery_key;
    bool restore_deterministic_wallet = false;
    if (field_seed_found)
    {
      if (!crypto::ElectrumWords::words_to_bytes(field_seed, recovery_key, old_language))
      {
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("Electrum-style word list failed verification"));
      }
      restore_deterministic_wallet = true;

      GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, seed_passphrase, std::string, String, false, std::string());
      if (field_seed_passphrase_found)
      {
        if (!field_seed_passphrase.empty())
          recovery_key = cryptonote::decrypt_key(recovery_key, field_seed_passphrase);
      }
    }

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, address, std::string, String, false, std::string());

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, create_address_file, int, Int, false, false);
    bool create_address_file = field_create_address_file;

    // compatibility checks
    if (!field_seed_found && !field_viewkey_found && !field_spendkey_found)
    {
      THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("At least one of either an Electrum-style word list, private view key, or private spend key must be specified"));
    }
    if (field_seed_found && (field_viewkey_found || field_spendkey_found))
    {
      THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("Both Electrum-style word list and private key(s) specified"));
    }

    // if an address was given, we check keys against it, and deduce the spend
    // public key if it was not given
    if (field_address_found)
    {
      cryptonote::address_parse_info info;
      if(!get_account_address_from_str(info, nettype, field_address))
      {
        THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("invalid address"));
      }
      if (field_viewkey_found)
      {
        crypto::public_key pkey;
        if (!crypto::secret_key_to_public_key(viewkey, pkey)) {
          THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to verify view key secret key"));
        }
        if (info.address.m_view_public_key != pkey) {
          THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("view key does not match standard address"));
        }
      }
      if (field_spendkey_found)
      {
        crypto::public_key pkey;
        if (!crypto::secret_key_to_public_key(spendkey, pkey)) {
          THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to verify spend key secret key"));
        }
        if (info.address.m_spend_public_key != pkey) {
          THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("spend key does not match standard address"));
        }
      }
    }

    const bool deprecated_wallet = restore_deterministic_wallet && ((old_language == crypto::ElectrumWords::old_language_name) ||
      crypto::ElectrumWords::get_is_old_style_seed(field_seed));
    THROW_WALLET_EXCEPTION_IF(deprecated_wallet, tools::error::wallet_internal_error,
      tools::wallet2::tr("Cannot generate deprecated wallets from JSON"));

    wallet.reset(make_basic(vm, unattended, opts, password_prompter).release());
    wallet->set_refresh_from_block_height(field_scan_from_height);
    wallet->explicit_refresh_from_block_height(field_scan_from_height_found);
    if (!old_language.empty())
      wallet->set_seed_language(old_language);

    try
    {
      if (!field_seed.empty())
      {
        wallet->generate(field_filename, field_password, recovery_key, recover, false, create_address_file);
        password = field_password;
      }
      else if (field_viewkey.empty() && !field_spendkey.empty())
      {
        wallet->generate(field_filename, field_password, spendkey, recover, false, create_address_file);
        password = field_password;
      }
      else
      {
        cryptonote::account_public_address address;
        if (!crypto::secret_key_to_public_key(viewkey, address.m_view_public_key)) {
          THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to verify view key secret key"));
        }

        if (field_spendkey.empty())
        {
          // if we have an address but no spend key, we can deduce the spend public key
          // from the address
          if (field_address_found)
          {
            cryptonote::address_parse_info info;
            if(!get_account_address_from_str(info, nettype, field_address))
            {
              THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, std::string(tools::wallet2::tr("failed to parse address: ")) + field_address);
            }
            address.m_spend_public_key = info.address.m_spend_public_key;
          }
          else
          {
            THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("Address must be specified in order to create watch-only wallet"));
          }
          wallet->generate(field_filename, field_password, address, viewkey, create_address_file);
          password = field_password;
        }
        else
        {
          if (!crypto::secret_key_to_public_key(spendkey, address.m_spend_public_key)) {
            THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, tools::wallet2::tr("failed to verify spend key secret key"));
          }
          wallet->generate(field_filename, field_password, address, spendkey, viewkey, create_address_file);
          password = field_password;
        }
      }
    }
    catch (const std::exception& e)
    {
      THROW_WALLET_EXCEPTION(tools::error::wallet_internal_error, std::string(tools::wallet2::tr("failed to generate new wallet: ")) + e.what());
    }
    return true;
  };

  if (do_generate())
  {
    return {std::move(wallet), tools::password_container(password)};
  }
  return {nullptr, tools::password_container{}};
}

std::string strjoin(const std::vector<size_t> &V, const char *sep)
{
  std::stringstream ss;
  bool first = true;
  for (const auto &v: V)
  {
    if (!first)
      ss << sep;
    ss << std::to_string(v);
    first = false;
  }
  return ss.str();
}

bool emplace_or_replace(std::unordered_multimap<crypto::hash, tools::wallet2::pool_payment_details> &container,
  const crypto::hash &key, const tools::wallet2::pool_payment_details &pd)
{
  auto range = container.equal_range(key);
  for (auto i = range.first; i != range.second; ++i)
  {
    if (i->second.m_pd.m_tx_hash == pd.m_pd.m_tx_hash && i->second.m_pd.m_subaddr_index == pd.m_pd.m_subaddr_index)
    {
      i->second = pd;
      return false;
    }
  }
  container.emplace(key, pd);
  return true;
}

void drop_from_short_history(std::list<crypto::hash> &short_chain_history, size_t N)
{
  std::list<crypto::hash>::iterator right;
  // drop early N off, skipping the genesis block
  if (short_chain_history.size() > N) {
    right = short_chain_history.end();
    std::advance(right,-1);
    std::list<crypto::hash>::iterator left = right;
    std::advance(left, -N);
    short_chain_history.erase(left, right);
  }
}

size_t estimate_rct_tx_size(int n_inputs, int mixin, int n_outputs, size_t extra_size, bool clsag, bool bulletproof_plus, int n_token_inputs = 0, int n_token_outputs = 0)
{
  size_t size = 0;

  // tx prefix

  // first few bytes
  size += 1 + 6;

  // vin
  size += n_inputs * (1+6+(mixin+1)*2+32);

  // vout
  size += n_outputs * (6+32);

  // extra
  size += extra_size;

  // rct signatures

  // type
  size += 1;

  // rangeSigs
  size_t log_padded_outputs = 0;
  while ((1<<log_padded_outputs) < n_outputs)
    ++log_padded_outputs;
  size += (2 * (6 + log_padded_outputs) + (bulletproof_plus ? 6 : (4 + 5))) * 32 + 3;

  // MGs/CLSAGs
  if (clsag)
    size += n_inputs * (32 * (mixin+1) + 64);
  else
    size += n_inputs * (64 * (mixin+1) + 32);

  // mixRing - not serialized, can be reconstructed
  /* size += 2 * 32 * (mixin+1) * n_inputs; */

  // pseudoOuts
  size += 32 * n_inputs;
  // ecdhInfo
  size += 8 * n_outputs;
  // outPk - only commitment is saved
  size += 32 * n_outputs;
  // txnFee
  size += 4;

  // HF22 privacy-token (zyphora) extras that the generic estimate above does
  // not know about.
  //
  // A zyphora input is signed by a ZY_sig instead of a regular CLSAG:
  //   clsag_ggx   = s_g + s_x + c1 + D + E = 64*(mixin+1) + 96 bytes
  //                 (vs CLSAG's 32*(mixin+1) + 64)
  //   pseudo-outs = amount commitment + blinded token id = 64 (vs 32)
  // so each token input costs an extra 32*(mixin+1) + 64 bytes, plus a few
  // bytes of variant tag / vector length overhead.
  if (n_token_inputs > 0)
    size += n_token_inputs * (32 * (mixin+1) + 64 + 8);

  if (n_token_outputs > 0)
  {
    // Each zyphora output additionally carries:
    //  - a 32-byte blinded token id in vout,
    //  - a 96-byte entry in the UG aggregation proof (E'_j, y0_j, y1_j),
    //  - a BGE surjection proof of 32*(4 + 4*m) bytes, m = ceil(log4(ring)).
    size_t bge_m = 0;
    for (size_t cap = 1; cap < size_t(mixin + 1); cap *= 4)
      ++bge_m;
    size += n_token_outputs * (32 + 96 + 32 * (4 + 4 * bge_m) + 8);

    // Per-tx extras when any zyphora output is present:
    //  - a second Bulletproof+ (zy_outs_range_proof) covering the token
    //    outputs on fixed generators,
    //  - the aggregation proof's shared challenge c,
    //  - the zy balance proof (P + linear composition proof).
    size_t log_padded_token_outputs = 0;
    while ((size_t(1) << log_padded_token_outputs) < size_t(n_token_outputs))
      ++log_padded_token_outputs;
    size += 32 * (6 + 2 * (6 + log_padded_token_outputs)) + 3; // token BP+
    size += 32;  // aggregation proof challenge
    size += 160; // balance proof + variant tags
  }

  LOG_PRINT_L2("estimated bulletproof rct tx size for " << n_inputs << " inputs (" << n_token_inputs << " token) with ring size " << (mixin+1) << " and " << n_outputs << " outputs (" << n_token_outputs << " token): " << size << " (" << ((32 * n_inputs/*+1*/) + 2 * 32 * (mixin+1) * n_inputs + 32 * n_outputs) << " saved)");
  return size;
}

uint64_t estimate_tx_weight(int n_inputs, int mixin, int n_outputs, size_t extra_size, bool clsag, bool bulletproof_plus, int n_token_inputs = 0, int n_token_outputs = 0)
{
  size_t size = estimate_rct_tx_size(n_inputs, mixin, n_outputs, extra_size, clsag, bulletproof_plus, n_token_inputs, n_token_outputs);
  if (n_outputs > 2)    
  {
    const uint64_t bp_base = (32 * ((bulletproof_plus ? 6 : 9) + 7 * 2)) / 2; // notional size of a 2 output proof, normalized to 1 proof (ie, divided by 2)
    size_t log_padded_outputs = 2;
    while ((1<<log_padded_outputs) < n_outputs)
      ++log_padded_outputs;
    uint64_t nlr = 2 * (6 + log_padded_outputs);
    const uint64_t bp_size = 32 * ((bulletproof_plus ? 6 : 9) + nlr);
    const uint64_t bp_clawback = (bp_base * (1<<log_padded_outputs) - bp_size) * 4 / 5;
    MDEBUG("clawback on size " << size << ": " << bp_clawback);
    size += bp_clawback;
  }
  return size;
}

uint64_t estimate_fee(int n_inputs, int mixin, int n_outputs, size_t extra_size, bool clsag, bool bulletproof_plus, byte_and_output_fees base_fees, uint64_t fee_percent, uint64_t fee_fixed, uint64_t fee_quantization_mask, int n_token_inputs = 0, int n_token_outputs = 0)
{
  const size_t estimated_tx_weight = estimate_tx_weight(n_inputs, mixin, n_outputs, extra_size, clsag, bulletproof_plus, n_token_inputs, n_token_outputs);
  LOG_PRINT_L1("estimated_tx_weight for rct tx: " << estimated_tx_weight);
  return calculate_fee_from_weight(base_fees, estimated_tx_weight, n_outputs, fee_percent, fee_fixed, fee_quantization_mask);
}

uint64_t calculate_fee(const cryptonote::transaction &tx, size_t blob_size, byte_and_output_fees base_fees, uint64_t fee_percent, uint64_t fee_fixed, uint64_t fee_quantization_mask)
{
  return calculate_fee_from_weight(base_fees, cryptonote::get_transaction_weight(tx, blob_size), tx.vout.size(), fee_percent, fee_fixed, fee_quantization_mask);
}

bool get_short_payment_id(crypto::hash8 &payment_id8, const tools::wallet2::pending_tx &ptx, hw::device &hwdev)
{
  std::vector<tx_extra_field> tx_extra_fields;
  parse_tx_extra(ptx.tx.extra, tx_extra_fields); // ok if partially parsed
  cryptonote::tx_extra_nonce extra_nonce;
  if (find_tx_extra_field_by_type(tx_extra_fields, extra_nonce))
  {
    if(get_encrypted_payment_id_from_tx_extra_nonce(extra_nonce.nonce, payment_id8))
    {
      if (ptx.dests.empty())
      {
        MWARNING("Encrypted payment id found, but no destinations public key, cannot decrypt");
        return false;
      }
      return hwdev.decrypt_payment_id(payment_id8, ptx.dests[0].addr.m_view_public_key, ptx.tx_key);
    }
  }
  return false;
}

wallet::tx_construction_data get_construction_data_with_decrypted_short_payment_id(const tools::wallet2::pending_tx &ptx, hw::device &hwdev)
{
  wallet::tx_construction_data construction_data = ptx.construction_data;
  crypto::hash8 payment_id = null_hash8;
  if (get_short_payment_id(payment_id, ptx, hwdev))
  {
    // Remove encrypted
    remove_field_from_tx_extra<cryptonote::tx_extra_nonce>(construction_data.extra);
    // Add decrypted
    std::string extra_nonce;
    set_encrypted_payment_id_to_tx_extra_nonce(extra_nonce, payment_id);
    THROW_WALLET_EXCEPTION_IF(!add_extra_nonce_to_tx_extra(construction_data.extra, extra_nonce),
        tools::error::wallet_internal_error, "Failed to add decrypted payment id to tx extra");
    LOG_PRINT_L1("Decrypted payment ID: " << payment_id);
  }
  return construction_data;
}

uint32_t get_subaddress_clamped_sum(uint32_t idx, uint32_t extra)
{
  constexpr uint32_t uint32_max = std::numeric_limits<uint32_t>::max();
  if (idx > uint32_max - extra)
    return uint32_max;
  return idx + extra;
}

void setup_shim(hw::wallet_shim * shim, tools::wallet2 * wallet)
{
  shim->get_tx_pub_key_from_received_outs = [wallet] (const auto& td) { return wallet->get_tx_pub_key_from_received_outs(td); };
}

bool get_pruned_tx(const nlohmann::json& entry, cryptonote::transaction &tx, crypto::hash &tx_hash)
{
  cryptonote::blobdata bd;

  // easy case if we have the whole tx
  if (auto hex_it = entry.find("as_hex"); hex_it != entry.end() || entry.contains("data") || (entry.contains("prunable") && entry.contains("pruned")))
  {
    std::string hex_blob;
    if (hex_it != entry.end())
      hex_blob = hex_it->get<std::string>();
    else if (entry.contains("data"))
      hex_blob = entry["data"].get<std::string>();
    else
      hex_blob = entry["pruned"].get<std::string>() + entry["prunable"].get<std::string>();

    CHECK_AND_ASSERT_MES(oxenc::is_hex(hex_blob), false, "Invalid tx data");
    bd = oxenc::from_hex(hex_blob);
    CHECK_AND_ASSERT_MES(cryptonote::parse_and_validate_tx_from_blob(bd, tx), false, "Invalid tx data");
    tx_hash = cryptonote::get_transaction_hash(tx);
    // if the hash was given, check it matches
    CHECK_AND_ASSERT_MES(entry.value("tx_hash", ""sv).empty() || tools::type_to_hex(tx_hash) == entry["tx_hash"], false,
        "Response claims a different hash than the data yields");
    return true;
  }
  // case of a pruned tx with its prunable data hash
  if (entry.contains("pruned") && entry.contains("prunable_hash"))
  {
    crypto::hash ph;
    CHECK_AND_ASSERT_MES(tools::hex_to_type(entry["prunable_hash"].get<std::string_view>(), ph), false, "Failed to parse prunable hash");
    CHECK_AND_ASSERT_MES(oxenc::is_hex(entry["pruned"].get<std::string_view>()), false, "Invalid pruned tx entry");
    bd = oxenc::from_hex(entry["pruned"].get<std::string_view>());
    CHECK_AND_ASSERT_MES(parse_and_validate_tx_base_from_blob(bd, tx), false, "Invalid base tx data");
    // only v2 txes can calculate their txid after pruned
    if (bd[0] > 1)
    {
      tx_hash = cryptonote::get_pruned_transaction_hash(tx, ph);
    }
    else
    {
      // for v1, we trust the dameon
      CHECK_AND_ASSERT_MES(tools::hex_to_type(entry["tx_hash"].get<std::string_view>(), tx_hash), false, "Failed to parse tx hash");
    }
    return true;
  }
  return false;
}

/**
 * @brief Derives the chacha key to encrypt wallet cache files given the chacha key to encrypt the wallet keys files
 *
 * @param keys_data_key the chacha key that encrypts wallet keys files
 * @return crypto::chacha_key the chacha key that encrypts the wallet cache files
 */
crypto::chacha_key derive_cache_key(const crypto::chacha_key& keys_data_key, const unsigned char domain_separator)
{
  static_assert(HASH_SIZE == sizeof(crypto::chacha_key), "Mismatched sizes of hash and chacha key");

  crypto::chacha_key cache_key;
  epee::mlocked<tools::scrubbed_arr<char, HASH_SIZE+1>> cache_key_data;
  memcpy(cache_key_data.data(), &keys_data_key, HASH_SIZE);
  cache_key_data[HASH_SIZE] = domain_separator;
  cn_fast_hash(cache_key_data.data(), HASH_SIZE+1, (crypto::hash&) cache_key);

  return cache_key;
}

  //-----------------------------------------------------------------
} //namespace

namespace tools
{

const char* wallet2::tr(const char* str) { return i18n_translate(str, "tools::wallet2"); }

gamma_picker::gamma_picker(const std::vector<uint64_t> &rct_offsets, double shape, double scale):
    rct_offsets(rct_offsets)
{
  gamma = std::gamma_distribution<double>(shape, scale);
  THROW_WALLET_EXCEPTION_IF(rct_offsets.size() <= DEFAULT_TX_SPENDABLE_AGE_V17, error::wallet_internal_error, "Bad offset calculation");
  const size_t blocks_in_a_year = BLOCKS_PER_DAY * 365;
  const size_t blocks_to_consider = std::min<size_t>(rct_offsets.size(), blocks_in_a_year);
  const double outputs_to_consider = rct_offsets.back() - (blocks_to_consider < rct_offsets.size() ? rct_offsets[rct_offsets.size() - blocks_to_consider - 1] : 0);
  begin = rct_offsets.data();
  end = rct_offsets.data() + rct_offsets.size() - (std::max<uint64_t>(1, DEFAULT_TX_SPENDABLE_AGE_V17) - 1);
  num_rct_outputs = *(end - 1);
  THROW_WALLET_EXCEPTION_IF(num_rct_outputs == 0, error::wallet_internal_error, "No rct outputs");
  average_output_time = tools::to_seconds(TARGET_BLOCK_TIME) * blocks_to_consider / outputs_to_consider; // this assumes constant target over the whole rct range
};

gamma_picker::gamma_picker(const std::vector<uint64_t> &rct_offsets): gamma_picker(rct_offsets, GAMMA_SHAPE, GAMMA_SCALE) {}

uint64_t gamma_picker::pick()
{
  double x = gamma(engine);
  x = exp(x);
  uint64_t output_index = x / average_output_time;
  if (output_index >= num_rct_outputs)
    return std::numeric_limits<uint64_t>::max(); // bad pick
  output_index = num_rct_outputs - 1 - output_index;

  const uint64_t *it = std::lower_bound(begin, end, output_index);
  THROW_WALLET_EXCEPTION_IF(it == end, error::wallet_internal_error, "output_index not found");
  uint64_t index = std::distance(begin, it);

  const uint64_t first_rct = index == 0 ? 0 : rct_offsets[index - 1];
  const uint64_t n_rct = rct_offsets[index] - first_rct;
  if (n_rct == 0)
    return std::numeric_limits<uint64_t>::max(); // bad pick
  MTRACE("Picking 1/" << n_rct << " in block " << index);
  return first_rct + crypto::rand_idx(n_rct);
};

std::mutex wallet_keys_unlocker::lockers_mutex;
unsigned int wallet_keys_unlocker::lockers = 0;
wallet_keys_unlocker::wallet_keys_unlocker(wallet2 &w, const std::optional<tools::password_container> &password):
  w(w),
  locked((bool) password)
{
  std::lock_guard lock{lockers_mutex};
  if (lockers++ > 0)
    locked = false;
  if (!locked || w.is_unattended() || w.ask_password() != tools::wallet2::AskPasswordToDecrypt || w.watch_only() || w.is_background_syncing())
  {
    locked = false;
    return;
  }
  const epee::wipeable_string pass = password->password();
  w.generate_chacha_key_from_password(pass, key);
  w.decrypt_keys(key);
}

wallet_keys_unlocker::wallet_keys_unlocker(wallet2 &w, bool locked, const epee::wipeable_string &password):
  w(w),
  locked(locked)
{
  std::lock_guard lock{lockers_mutex};
  if (lockers++ > 0)
    locked = false;
  if (!locked)
    return;
  w.generate_chacha_key_from_password(password, key);
  w.decrypt_keys(key);
}

wallet_keys_unlocker::~wallet_keys_unlocker()
{
  try
  {
    std::lock_guard lock{lockers_mutex};
    if (lockers == 0)
    {
      MERROR("There are no lockers in wallet_keys_unlocker dtor");
      return;
    }
    --lockers;
    if (!locked)
      return;
    w.encrypt_keys(key);
  }
  catch (...)
  {
    MERROR("Failed to re-encrypt wallet keys");
    // do not propagate through dtor, we'd crash
  }
}

void wallet_device_callback::on_button_request(uint64_t code)
{
  if (wallet)
    wallet->on_device_button_request(code);
}

void wallet_device_callback::on_button_pressed()
{
  if (wallet)
    wallet->on_device_button_pressed();
}

std::optional<epee::wipeable_string> wallet_device_callback::on_pin_request()
{
  if (wallet)
    return wallet->on_device_pin_request();
  return std::nullopt;
}

std::optional<epee::wipeable_string> wallet_device_callback::on_passphrase_request(bool& on_device)
{
  if (wallet)
    return wallet->on_device_passphrase_request(on_device);
  else
    on_device = true;
  return std::nullopt;
}

void wallet_device_callback::on_progress(const hw::device_progress& event)
{
  if (wallet)
    wallet->on_device_progress(event);
}

wallet2::wallet2(network_type nettype, uint64_t kdf_rounds, bool unattended):
  m_multisig_rescan_info(NULL),
  m_multisig_rescan_k(NULL),
  m_upper_transaction_weight_limit(0),
  m_run(true),
  m_callback(0),
  m_trusted_daemon(false),
  m_nettype(nettype),
  m_multisig_rounds_passed(0),
  m_always_confirm_transfers(true),
  m_print_ring_members(false),
  m_store_tx_info(true),
  m_default_mixin(0),
  m_default_priority(0),
  m_refresh_type(RefreshOptimizeCoinbase),
  m_auto_refresh(true),
  m_first_refresh_done(false),
  m_refresh_from_block_height(0),
  m_explicit_refresh_from_block_height(true),
  m_confirm_non_default_ring_size(true),
  m_ask_password(AskPasswordToDecrypt),
  m_min_output_count(0),
  m_min_output_value(0),
  m_merge_destinations(false),
  m_confirm_backlog(true),
  m_confirm_backlog_threshold(0),
  m_confirm_export_overwrite(true),
  m_segregate_pre_fork_outputs(true),
  m_key_reuse_mitigation2(true),
  m_segregation_height(0),
  m_ignore_outputs_above(beldex::MONEY_SUPPLY),
  m_ignore_outputs_below(0),
  m_track_uses(false),
  m_is_background_wallet(false),
  m_background_sync_type(BackgroundSyncOff),
  m_background_syncing(false),
  m_processing_background_cache(false),
  m_custom_background_key(std::nullopt),
  m_inactivity_lock_timeout(m_nettype == network_type::MAINNET ? DEFAULT_INACTIVITY_LOCK_TIMEOUT : 0s),
  m_is_initialized(false),
  m_kdf_rounds(kdf_rounds),
  is_old_file_format(false),
  m_watch_only(false),
  m_multisig(false),
  m_multisig_threshold(0),
  m_node_rpc_proxy(m_http_client),
  m_account_public_address{crypto::null_pkey, crypto::null_pkey},
  m_subaddress_lookahead_major(SUBADDRESS_LOOKAHEAD_MAJOR),
  m_subaddress_lookahead_minor(SUBADDRESS_LOOKAHEAD_MINOR),
  m_light_wallet(false),
  m_light_wallet_scanned_block_height(0),
  m_light_wallet_blockchain_height(0),
  m_light_wallet_connected(false),
  m_light_wallet_balance(0),
  m_light_wallet_unlocked_balance(0),
  m_original_keys_available(false),
  m_message_store(),
  m_key_device_type(hw::device::type::SOFTWARE),
  m_ring_history_saved(false),
  m_ringdb(),
  m_last_block_reward(0),
  m_encrypt_keys_after_refresh(std::nullopt),
  m_decrypt_keys_lockers(0),
  m_unattended(unattended),
  m_devices_registered(false),
  m_device_last_key_image_sync(0),
  m_offline(false),
  m_rpc_version(0),
  m_has_ever_refreshed_from_node(false)
{
}

wallet2::~wallet2()
{
}

bool wallet2::has_testnet_option(const boost::program_options::variables_map& vm)
{
  return command_line::get_arg(vm, options().testnet);
}

bool wallet2::has_disable_rpc_long_poll(const boost::program_options::variables_map& vm)
{
  return command_line::get_arg(vm, options().disable_rpc_long_poll);
}

bool wallet2::has_devnet_option(const boost::program_options::variables_map& vm)
{
  return command_line::get_arg(vm, options().devnet);
}

std::vector<std::string> wallet2::has_deprecated_options(const boost::program_options::variables_map& vm)
{
  std::vector<std::string> warnings;

  // These are deprecated as of beldex 8.x:
  if (!command_line::is_arg_defaulted(vm, options().daemon_host))
    warnings.emplace_back("--daemon-host. Use '--daemon-address http://HOSTNAME' instead");
  if (!command_line::is_arg_defaulted(vm, options().daemon_port))
    warnings.emplace_back("--daemon-port. Use '--daemon-address http://HOSTNAME:PORT' instead");
  if (!command_line::is_arg_defaulted(vm, options().daemon_ssl))
    warnings.emplace_back("--daemon-ssl has no effect. Use '--daemon-address https://...' instead");

  return warnings;
}

std::string wallet2::device_name_option(const boost::program_options::variables_map& vm)
{
  return command_line::get_arg(vm, options().hw_device);
}

std::string wallet2::device_derivation_path_option(const boost::program_options::variables_map &vm)
{
  return command_line::get_arg(vm, options().hw_device_derivation_path);
}

void wallet2::init_options(boost::program_options::options_description& desc_params, boost::program_options::options_description& hidden_params)
{
  const options opts{};
  command_line::add_arg(desc_params, opts.daemon_address);
  // deprecated:
  command_line::add_arg(hidden_params, opts.daemon_host);
  command_line::add_arg(hidden_params, opts.daemon_port);
  command_line::add_arg(hidden_params, opts.daemon_ssl);

  command_line::add_arg(desc_params, opts.daemon_login);
  command_line::add_arg(desc_params, opts.proxy);
  command_line::add_arg(desc_params, opts.trusted_daemon);
  command_line::add_arg(desc_params, opts.untrusted_daemon);
  command_line::add_arg(desc_params, opts.daemon_ssl_private_key);
  command_line::add_arg(desc_params, opts.daemon_ssl_certificate);
  command_line::add_arg(desc_params, opts.daemon_ssl_ca_certificates);
  command_line::add_arg(desc_params, opts.daemon_ssl_allow_any_cert);
  command_line::add_arg(desc_params, opts.password);
  command_line::add_arg(desc_params, opts.password_file);
  command_line::add_arg(desc_params, opts.testnet);
  command_line::add_arg(desc_params, opts.devnet);
  command_line::add_arg(desc_params, opts.regtest);
  command_line::add_arg(desc_params, opts.shared_ringdb_dir);
  command_line::add_arg(desc_params, opts.kdf_rounds);
  mms::message_store::init_options(desc_params);
  command_line::add_arg(desc_params, opts.hw_device);
  command_line::add_arg(desc_params, opts.hw_device_address);
  command_line::add_arg(desc_params, opts.hw_device_derivation_path);
  command_line::add_arg(desc_params, opts.tx_notify);
  command_line::add_arg(desc_params, opts.offline);
  command_line::add_arg(desc_params, opts.disable_rpc_long_poll);
  command_line::add_arg(desc_params, opts.extra_entropy);
}

std::pair<std::unique_ptr<wallet2>, tools::password_container> wallet2::make_from_json(const boost::program_options::variables_map& vm, bool unattended, const fs::path& json_file, const std::function<std::optional<tools::password_container>(const char *, bool)> &password_prompter)
{
  const options opts{};
  return generate_from_json(json_file, vm, unattended, opts, password_prompter);
}

std::pair<std::unique_ptr<wallet2>, password_container> wallet2::make_from_file(
  const boost::program_options::variables_map& vm, bool unattended, const fs::path& wallet_file, const std::function<std::optional<tools::password_container>(const char *, bool)> &password_prompter)
{
  const options opts{};
  auto pwd = get_password(vm, opts, password_prompter, false);
  if (!pwd)
  {
    return {nullptr, password_container{}};
  }
  auto wallet = make_basic(vm, unattended, opts, password_prompter);
  if (wallet && !wallet_file.empty())
  {
    wallet->load(wallet_file, pwd->password());
  }
  return {std::move(wallet), std::move(*pwd)};
}

std::pair<std::unique_ptr<wallet2>, password_container> wallet2::make_new(const boost::program_options::variables_map& vm, bool unattended, const std::function<std::optional<password_container>(const char *, bool)> &password_prompter)
{
  const options opts{};
  auto pwd = get_password(vm, opts, password_prompter, true);
  if (!pwd)
  {
    return {nullptr, password_container{}};
  }
  return {make_basic(vm, unattended, opts, password_prompter), std::move(*pwd)};
}

std::unique_ptr<wallet2> wallet2::make_dummy(const boost::program_options::variables_map& vm, bool unattended, const std::function<std::optional<tools::password_container>(const char *, bool)> &password_prompter)
{
  const options opts{};
  return make_basic(vm, unattended, opts, password_prompter);
}

std::string wallet2::get_default_daemon_address() {
  std::lock_guard lock{default_daemon_address_mutex};
  return default_daemon_address;
}

//----------------------------------------------------------------------------------------------------
bool wallet2::set_daemon(std::string daemon_address, std::optional<tools::login> daemon_login, std::string proxy, bool trusted_daemon)
{
  // If we're given a raw address, prepend http, and (possibly) append the default port
  if (!tools::starts_with(daemon_address, "http://") && !tools::starts_with(daemon_address, "https://"))
  {
    if (auto pos = daemon_address.find(':'); pos == std::string::npos)
      daemon_address += ":" + std::to_string(cryptonote::get_config(m_nettype).RPC_DEFAULT_PORT);
    daemon_address.insert(0, "http://"sv);
  }

  bool localhost = false;
  try {
    auto [proto, host, port, uri] = rpc::http_client::parse_url(daemon_address);
    localhost = tools::is_local_address(host);
  } catch (const rpc::http_client_error& e) {
    MWARNING("Invalid daemon URL: "s + e.what());
    return false;
  }

  m_http_client.set_base_url(daemon_address);
  m_http_client.set_timeout(rpc_timeout);
  if (daemon_login)
    m_http_client.set_auth(daemon_login->username, daemon_login->password.password().view());
  else
    m_http_client.set_auth();

  // If the proxy is given but starts with an address/hostname then prepend `socks4a://`.
  // Use a regex here rather than parsing the URL (as above) because you might want to specify
  // authentication info (e.g. with an HTTP or SOCKS5 proxy), which parse_url doesn't handle.
  if (!proxy.empty() && !std::regex_search(proxy, protocol_re))
    proxy.insert(0, "socks4a://"sv);
  m_http_client.set_proxy(std::move(proxy));

  m_trusted_daemon = trusted_daemon;

  // Copy everything to the long poll client as well:
  m_long_poll_client.copy_params_from(m_http_client);
  m_long_poll_local = localhost;

  m_node_rpc_proxy.invalidate();

  std::string url = m_http_client.get_base_url();
  MINFO("set daemon to " << (url.empty() ? "(none, offline)" : url));
  {
    std::lock_guard lock{default_daemon_address_mutex};
    default_daemon_address = std::move(url);
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::init(std::string daemon_address, std::optional<tools::login> daemon_login, std::string proxy, uint64_t upper_transaction_weight_limit, bool trusted_daemon)
{
  if (!set_daemon(std::move(daemon_address), std::move(daemon_login), std::move(proxy), trusted_daemon))
    return false;

  m_is_initialized = true;
  m_upper_transaction_weight_limit = upper_transaction_weight_limit;
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::set_proxy(const std::string &address)
{
  m_http_client.set_proxy(address);
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::is_deterministic() const
{
  crypto::secret_key second;
  keccak((uint8_t *)&get_account().get_keys().m_spend_secret_key, sizeof(crypto::secret_key), (uint8_t *)&second, sizeof(crypto::secret_key));
  sc_reduce32((uint8_t *)&second);
  return memcmp(second.data,get_account().get_keys().m_view_secret_key.data, sizeof(crypto::secret_key)) == 0;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::get_seed(epee::wipeable_string& electrum_words, const epee::wipeable_string &passphrase) const
{
  bool keys_deterministic = is_deterministic();
  if (!keys_deterministic)
  {
    std::cout << "This is not a deterministic wallet" << std::endl;
    return false;
  }
  if (seed_language.empty())
  {
    std::cout << "seed_language not set" << std::endl;
    return false;
  }

  crypto::secret_key key = get_account().get_keys().m_spend_secret_key;
  if (!passphrase.empty())
    key = cryptonote::encrypt_key(key, passphrase);
  if (!crypto::ElectrumWords::bytes_to_words(key, electrum_words, seed_language))
  {
    std::cout << "Failed to create seed from key for language: " << seed_language << std::endl;
    return false;
  }

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::get_multisig_seed(epee::wipeable_string& seed, const epee::wipeable_string &passphrase, bool raw) const
{
  bool ready;
  uint32_t threshold, total;
  if (!multisig(&ready, &threshold, &total))
  {
    std::cout << "This is not a multisig wallet" << std::endl;
    return false;
  }
  if (!ready)
  {
    std::cout << "This multisig wallet is not yet finalized" << std::endl;
    return false;
  }
  if (!raw && seed_language.empty())
  {
    std::cout << "seed_language not set" << std::endl;
    return false;
  }

  crypto::secret_key skey;
  crypto::public_key pkey;
  const account_keys &keys = get_account().get_keys();
  epee::wipeable_string data;
  data.append((const char*)&threshold, sizeof(uint32_t));
  data.append((const char*)&total, sizeof(uint32_t));
  skey = keys.m_spend_secret_key;
  data.append((const char*)&skey, sizeof(skey));
  pkey = keys.m_account_address.m_spend_public_key;
  data.append((const char*)&pkey, sizeof(pkey));
  skey = keys.m_view_secret_key;
  data.append((const char*)&skey, sizeof(skey));
  pkey = keys.m_account_address.m_view_public_key;
  data.append((const char*)&pkey, sizeof(pkey));
  for (const auto &skey: keys.m_multisig_keys)
    data.append((const char*)&skey, sizeof(skey));
  for (const auto &signer: m_multisig_signers)
    data.append((const char*)&signer, sizeof(signer));

  if (!passphrase.empty())
  {
    crypto::secret_key key;
    crypto::cn_slow_hash(passphrase.data(), passphrase.size(), (crypto::hash&)key, crypto::cn_slow_hash_type::heavy_v1);
    sc_reduce32((unsigned char*)key.data);
    data = encrypt(data.view(), key, true);
  }

  if (raw)
  {
    epee::wipeable_string seed;
    seed.reserve(oxenc::to_hex_size(data.size()));
    oxenc::to_hex(data.data(), data.data() + data.size(), std::back_inserter(seed));
  }
  else
  {
    if (!crypto::ElectrumWords::bytes_to_words(data.data(), data.size(), seed, seed_language))
    {
      std::cout << "Failed to encode seed";
      return false;
    }
  }

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::reconnect_device()
{
  bool r = true;
  hw::device &hwdev = lookup_device(m_device_name);
  hwdev.set_name(m_device_name);
  hwdev.set_address(m_device_address);
  hwdev.set_network_type(m_nettype);
  hwdev.set_derivation_path(m_device_derivation_path);
  hwdev.set_callback(get_device_callback());
  r = hwdev.init();
  if (!r){
    MERROR("Could not init device");
    return false;
  }

  r = hwdev.connect();
  if (!r){
    MERROR("Could not connect to the device");
    return false;
  }

  m_account.set_device(hwdev);
  return true;
}
//----------------------------------------------------------------------------------------------------
/*!
 * \brief Gets the seed language
 */
const std::string &wallet2::get_seed_language() const
{
  return seed_language;
}
/*!
 * \brief Sets the seed language
 * \param language  Seed language to set to
 */
void wallet2::set_seed_language(const std::string &language)
{
  seed_language = language;
}
//----------------------------------------------------------------------------------------------------
cryptonote::account_public_address wallet2::get_subaddress(const cryptonote::subaddress_index& index) const
{
  hw::device &hwdev = m_account.get_device();
  return hwdev.get_subaddress(m_account.get_keys(), index);
}
//----------------------------------------------------------------------------------------------------
std::optional<cryptonote::subaddress_index> wallet2::get_subaddress_index(const cryptonote::account_public_address& address) const
{
  auto index = m_subaddresses.find(address.m_spend_public_key);
  if (index == m_subaddresses.end())
    return std::nullopt;
  return index->second;
}
//----------------------------------------------------------------------------------------------------
std::vector<nlohmann::json> wallet2::collect_owned_tokens(const std::string& owner_hex,
    const std::function<nlohmann::json(const nlohmann::json& params)>& fetch_page)
{
  const auto bad_reply = [](const std::string& what) {
    return std::runtime_error{"Invalid daemon response to get_token_list: " + what};
  };

  std::vector<nlohmann::json> owned;
  uint64_t offset = 0;
  while (true)
  {
    const nlohmann::json page = fetch_page({
        {"owner", owner_hex},
        {"include_info", true},
        {"offset", offset},
        {"count", TOKEN_LIST_PAGE_SIZE}});

    const auto tokens_it = page.is_object() ? page.find("tokens") : page.end();
    if (tokens_it == page.end() || !tokens_it->is_array())
      throw std::runtime_error{"The daemon did not return token details from get_token_list; it is too old to list tokens by owner, please update it"};
    if (tokens_it->size() > TOKEN_LIST_PAGE_SIZE)
      throw bad_reply("page larger than requested");

    const auto total_it = page.find("total_count");
    if (total_it == page.end() || !total_it->is_number_unsigned())
      throw bad_reply("bad or missing field 'total_count'");
    const uint64_t total_count = total_it->get<uint64_t>();

    for (const auto& entry : *tokens_it)
    {
      if (!entry.is_object())
        throw bad_reply("token entry is not an object");
      const auto owner_it = entry.find("owner");
      if (owner_it == entry.end() || !owner_it->is_string())
        throw bad_reply("bad or missing field 'owner'");
      // Don't rely on the daemon having applied the filter.
      if (owner_it->get<std::string>() == owner_hex)
        owned.push_back(entry);
    }

    offset += tokens_it->size();
    if (tokens_it->empty() || offset >= total_count)
      break;
  }
  return owned;
}
//----------------------------------------------------------------------------------------------------
std::vector<nlohmann::json> wallet2::get_tokens_by_owner(const std::string& owner_hex)
{
  return collect_owned_tokens(owner_hex, [this](const nlohmann::json& params) {
    return json_rpc("get_token_list", params);
  });
}
//----------------------------------------------------------------------------------------------------
std::optional<wallet2::token_cache_entry> wallet2::get_validated_token_info(const crypto::token_id& token_id) const
{
  auto it = m_token_descriptors.find(token_id);
  if (it == m_token_descriptors.end())
    return std::nullopt;
  return it->second;
}
//----------------------------------------------------------------------------------------------------
std::optional<wallet2::token_display_info> wallet2::parse_unverified_token_info(const nlohmann::json& reply)
{
  if (!reply.is_object())
    return std::nullopt;
  const auto decimals = reply.find("decimal_point");
  if (decimals == reply.end() || !decimals->is_number_unsigned()
      || decimals->get<uint64_t>() > std::numeric_limits<uint8_t>::max())
    return std::nullopt;

  token_display_info info{};
  info.decimal_point = static_cast<uint8_t>(decimals->get<uint64_t>());
  if (const auto ticker = reply.find("ticker"); ticker != reply.end() && ticker->is_string())
    info.ticker = ticker->get<std::string>();
  info.verified = false;
  return info;
}
//----------------------------------------------------------------------------------------------------
std::optional<wallet2::token_display_info> wallet2::get_token_display_info(const crypto::token_id& token_id)
{
  // The wallet's own chain-validated metadata always wins, and is checked
  // before the remembered daemon replies: one of those may have been fetched
  // before the wallet scanned the token's registration, and must not shadow
  // the verified value. The descriptor is committed into the token_id
  // (get_or_calculate_token_id hashes the whole descriptor), so a value
  // recorded from a scanned registration cannot be spoofed.
  if (const auto validated = get_validated_token_info(token_id))
    return token_display_info{validated->decimal_point, validated->ticker, true};

  {
    std::lock_guard lock{m_unverified_token_info_mutex};
    if (const auto it = m_unverified_token_info.find(token_id); it != m_unverified_token_info.end())
      return it->second;
  }

  // The wallet has not seen the registration: fall back to the
  // unauthenticated get_token_info RPC, for display only.
  std::optional<token_display_info> info;
  const std::string token_hex = tools::type_to_hex(token_id);
  try
  {
    info = parse_unverified_token_info(json_rpc("get_token_info", {{"token_id", token_hex}}));
  }
  catch (const std::exception&)
  {
    return std::nullopt;
  }
  // Only a successful lookup is remembered: the token may not be registered
  // on the daemon yet, so a failure must be retried on the next call.
  if (!info)
    return std::nullopt;

  MWARNING("Token " << token_hex << " decimals came from the daemon (unverified): the wallet "
           "has not scanned this token's registration, so a malicious node could misreport its "
           "decimal point. Displayed amounts for this token may be wrong; sending, minting and "
           "burning it are refused until the registration is scanned.");

  std::lock_guard lock{m_unverified_token_info_mutex};
  m_unverified_token_info[token_id] = *info;
  return info;
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_pending_amounts_by_asset(const std::vector<pending_tx>& ptx_vector, uint64_t& native,
    std::map<crypto::token_id, uint64_t>& tokens)
{
  native = 0;
  tokens.clear();
  for (const auto& ptx : ptx_vector)
  {
    for (const auto& dest : ptx.dests)
    {
      if (dest.token_id == crypto::null_tid)
        native += dest.amount;
      else
        tokens[dest.token_id] += dest.amount;
    }
  }
}
//----------------------------------------------------------------------------------------------------
std::optional<uint8_t> wallet2::get_verified_token_decimal_point(const crypto::token_id& token_id) const
{
  if (const auto validated = get_validated_token_info(token_id))
    return validated->decimal_point;
  return std::nullopt;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::get_token_operation_details(const wallet::tx_construction_data& cd, token_operation_details& details, std::string& error) const
{
  using op_type = cryptonote::token_descriptor_operation_type;
  details = {};

  op_type expected = op_type::undefined;
  switch (cd.tx_type)
  {
    case txtype::register_privacy_token: expected = op_type::register_token; break;
    case txtype::mint_token:             expected = op_type::mint_token;     break;
    case txtype::update_token:           expected = op_type::update_token;   break;
    case txtype::burn_token:             expected = op_type::burn_token;     break;
    default: break;
  }
  const bool token_tx = expected != op_type::undefined;

  std::vector<cryptonote::tx_extra_field> fields;
  if (!cryptonote::parse_tx_extra(cd.extra, fields))
  {
    if (!token_tx)
      return true; // the chain finds no operation in an extra it cannot parse either
    error = tr("the extra of a token transaction cannot be parsed");
    return false;
  }

  const cryptonote::tx_extra_token_descriptor_operation* op = nullptr;
  size_t count = 0;
  for (const auto& field : fields)
    if (const auto* p = std::get_if<cryptonote::tx_extra_token_descriptor_operation>(&field))
    {
      if (!op) op = p;
      ++count;
    }

  if (!token_tx)
  {
    if (count == 0)
      return true;
    error = tr("the transaction carries a token operation but its type is not a token transaction type");
    return false;
  }
  if (count != 1)
  {
    error = tr("a token transaction must carry exactly one token operation, found ") + std::to_string(count);
    return false;
  }
  if (op->operation_type != expected)
  {
    error = tr("the token operation does not match the transaction type");
    return false;
  }

  const bool has_token_id   = op->field_is_set(cryptonote::token_field_token_id);
  const bool has_descriptor = op->field_is_set(cryptonote::token_field_descriptor);
  const bool has_amount     = op->field_is_set(cryptonote::token_field_amount);

  details.type = expected;
  switch (expected)
  {
    case op_type::register_token:
      if (!has_descriptor)
      {
        error = tr("the token registration carries no descriptor");
        return false;
      }
      details.has_descriptor = true;
      details.descriptor = op->descriptor;
      details.has_amount = true;
      details.amount = op->descriptor.current_supply;
      details.decimal_point = op->descriptor.decimal_point;
      details.ticker = op->descriptor.ticker;
      break;

    case op_type::mint_token:
    case op_type::burn_token:
      if (!has_token_id || !has_amount)
      {
        error = tr("the token mint or burn operation does not state its token id and amount");
        return false;
      }
      details.has_amount = true;
      details.amount = op->amount;
      break;

    case op_type::update_token:
      if (!has_token_id || !has_descriptor)
      {
        error = tr("the token update operation does not state its token id and descriptor");
        return false;
      }
      details.has_descriptor = true;
      details.descriptor = op->descriptor;
      break;

    default:
      error = tr("unknown token operation");
      return false;
  }

  details.token_id = cryptonote::get_or_calculate_token_id(*op);
  if (details.token_id == crypto::null_tid)
  {
    error = tr("the token operation has no valid token id");
    return false;
  }

  if (expected != op_type::register_token)
  {
    // decimals and ticker only from a registration this wallet scanned; an
    // update's descriptor restates them but comes from the unsigned file.
    if (const auto known = get_validated_token_info(details.token_id))
    {
      details.decimal_point = known->decimal_point;
      details.ticker = known->ticker;
    }
  }

  if (details.has_descriptor)
    details.owner_is_this_wallet =
        details.descriptor.owner == m_account.get_keys().m_account_address.m_spend_public_key;

  details.present = true;
  return true;
}
//----------------------------------------------------------------------------------------------------
std::vector<std::string> wallet2::describe_token_operation(const token_operation_details& details) const
{
  using op_type = cryptonote::token_descriptor_operation_type;
  std::vector<std::string> lines;
  if (!details.present)
    return lines;

  const std::string token_id_hex = tools::type_to_hex(details.token_id);
  const auto amount_str = [&details](uint64_t amount) {
    if (details.decimal_point)
      return cryptonote::print_token_amount(amount, *details.decimal_point) +
          (details.ticker.empty() ? std::string{} : " " + details.ticker);
    return std::to_string(amount) + tr(" atomic units (this wallet has not scanned the token's registration, so the decimal point is unknown)");
  };
  const auto owner_str = [&details]() {
    return tools::type_to_hex(details.descriptor.owner) +
        (details.owner_is_this_wallet ? tr(" (this wallet)") : tr(" (NOT this wallet)"));
  };

  switch (details.type)
  {
    case op_type::register_token:
      lines.push_back(std::string{tr("registers token ")} + details.descriptor.ticker + " (" + details.descriptor.full_name + "), " +
          tr("token id ") + token_id_hex);
      lines.push_back(std::string{tr("decimal point ")} + std::to_string(details.descriptor.decimal_point) +
          tr(", initial supply ") + amount_str(details.amount) +
          tr(", maximum supply ") + amount_str(details.descriptor.total_max_supply));
      lines.push_back(std::string{tr("owner ")} + owner_str());
      break;

    case op_type::mint_token:
      lines.push_back(std::string{tr("mints ")} + amount_str(details.amount) + tr(" of token ") + token_id_hex);
      break;

    case op_type::burn_token:
      lines.push_back(std::string{tr("burns ")} + amount_str(details.amount) + tr(" of token ") + token_id_hex +
          tr(" (destroyed permanently)"));
      break;

    case op_type::update_token:
      lines.push_back(std::string{tr("updates token ")} + token_id_hex +
          (details.ticker.empty() ? std::string{} : " (" + details.ticker + ")"));
      if (details.owner_is_this_wallet)
        lines.push_back(std::string{tr("owner after the update: ")} + owner_str());
      else
        lines.push_back(std::string{tr("WARNING: TRANSFERS OWNERSHIP of the token to ")} + owner_str() +
            tr(". This cannot be undone: this wallet will no longer be able to mint or update the token"));
      lines.push_back(std::string{tr("meta_info after the update: ")} + details.descriptor.meta_info);
      break;

    default:
      break;
  }
  return lines;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::parse_verified_token_amount(const crypto::token_id& token_id, std::string_view amount,
                                          uint64_t& atomic_amount, std::string& error) const
{
  atomic_amount = 0;
  const auto decimal_point = get_verified_token_decimal_point(token_id);
  if (!decimal_point)
  {
    error = std::string{tr("Cannot verify the decimal point of token ")} + tools::type_to_hex(token_id) +
        tr(": this wallet has not scanned the token's registration. Rescan the wallet from a "
           "height before the token's registration, then try again.");
    return false;
  }
  if (!cryptonote::parse_token_amount(atomic_amount, amount, *decimal_point))
  {
    error = std::string{tr("Invalid token amount: ")} + std::string{amount} + " (" +
        tr("expected a number with at most ") + std::to_string(*decimal_point) + tr(" decimal places") + ")";
    return false;
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
crypto::public_key wallet2::get_subaddress_spend_public_key(const cryptonote::subaddress_index& index) const
{
  hw::device &hwdev = m_account.get_device();
  return hwdev.get_subaddress_spend_public_key(m_account.get_keys(), index);
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::get_subaddress_as_str(const cryptonote::subaddress_index& index) const
{
  cryptonote::account_public_address address = get_subaddress(index);
  return cryptonote::get_account_address_as_str(m_nettype, !index.is_zero(), address);
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::get_integrated_address_as_str(const crypto::hash8& payment_id) const
{
  return cryptonote::get_account_integrated_address_as_str(m_nettype, get_address(), payment_id);
}
//----------------------------------------------------------------------------------------------------
void wallet2::add_subaddress_account(const std::string& label)
{
  uint32_t index_major = (uint32_t)get_num_subaddress_accounts();
  expand_subaddresses({index_major, 0});
  m_subaddress_labels[index_major][0] = label;
}
//----------------------------------------------------------------------------------------------------
void wallet2::add_subaddress(uint32_t index_major, const std::string& label)
{
  THROW_WALLET_EXCEPTION_IF(index_major >= m_subaddress_labels.size(), error::account_index_outofbound);
  uint32_t index_minor = (uint32_t)get_num_subaddresses(index_major);
  expand_subaddresses({index_major, index_minor});
  m_subaddress_labels[index_major][index_minor] = label;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::should_expand(const cryptonote::subaddress_index &index) const
{
  const uint32_t last_major = m_subaddress_labels.size() - 1 > (std::numeric_limits<uint32_t>::max() - m_subaddress_lookahead_major) ? std::numeric_limits<uint32_t>::max()  : (m_subaddress_labels.size() + m_subaddress_lookahead_major - 1);
  if (index.major > last_major)
    return false;
  const size_t nsub = index.major < m_subaddress_labels.size() ? m_subaddress_labels[index.major].size() : 0;
  const uint32_t last_minor = nsub - 1 > (std::numeric_limits<uint32_t>::max() - m_subaddress_lookahead_minor) ? std::numeric_limits<uint32_t>::max()  : (nsub + m_subaddress_lookahead_minor - 1);
  if (index.minor > last_minor)
    return false;
  return true;
}
//----------------------------------------------------------------------------------------------------
void wallet2::expand_subaddresses(const cryptonote::subaddress_index& index)
{
  hw::device &hwdev = m_account.get_device();
  if (m_subaddress_labels.size() <= index.major)
  {
    // add new accounts
    cryptonote::subaddress_index index2;
    const uint32_t major_end = get_subaddress_clamped_sum(index.major, m_subaddress_lookahead_major);
    for (index2.major = m_subaddress_labels.size(); index2.major < major_end; ++index2.major)
    {
      const uint32_t end = get_subaddress_clamped_sum((index2.major == index.major ? index.minor : 0), m_subaddress_lookahead_minor);
      const std::vector<crypto::public_key> pkeys = hwdev.get_subaddress_spend_public_keys(m_account.get_keys(), index2.major, 0, end);
      for (index2.minor = 0; index2.minor < end; ++index2.minor)
      {
         const crypto::public_key &D = pkeys[index2.minor];
         m_subaddresses[D] = index2;
      }
    }
    m_subaddress_labels.resize(index.major + 1, {"Untitled account"});
    m_subaddress_labels[index.major].resize(index.minor + 1);
    get_account_tags();
  }
  else if (m_subaddress_labels[index.major].size() <= index.minor)
  {
    // add new subaddresses
    const uint32_t end = get_subaddress_clamped_sum(index.minor, m_subaddress_lookahead_minor);
    const uint32_t begin = m_subaddress_labels[index.major].size();
    cryptonote::subaddress_index index2 = {index.major, begin};
    const std::vector<crypto::public_key> pkeys = hwdev.get_subaddress_spend_public_keys(m_account.get_keys(), index2.major, index2.minor, end);
    for (; index2.minor < end; ++index2.minor)
    {
       const crypto::public_key &D = pkeys[index2.minor - begin];
       m_subaddresses[D] = index2;
    }
    m_subaddress_labels[index.major].resize(index.minor + 1);
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::create_one_off_subaddress(const cryptonote::subaddress_index& index)
{
  const crypto::public_key pkey = get_subaddress_spend_public_key(index);
  m_subaddresses[pkey] = index;
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::get_subaddress_label(const cryptonote::subaddress_index& index) const
{
  if (index.major >= m_subaddress_labels.size() || index.minor >= m_subaddress_labels[index.major].size())
  {
    MERROR("Subaddress label doesn't exist");
    return "";
  }
  return m_subaddress_labels[index.major][index.minor];
}
//----------------------------------------------------------------------------------------------------
void wallet2::set_subaddress_label(const cryptonote::subaddress_index& index, const std::string &label)
{
  THROW_WALLET_EXCEPTION_IF(index.major >= m_subaddress_labels.size(), error::account_index_outofbound);
  THROW_WALLET_EXCEPTION_IF(index.minor >= m_subaddress_labels[index.major].size(), error::address_index_outofbound);
  m_subaddress_labels[index.major][index.minor] = label;
}
//----------------------------------------------------------------------------------------------------
void wallet2::set_subaddress_lookahead(size_t major, size_t minor)
{
  THROW_WALLET_EXCEPTION_IF(major == 0, error::wallet_internal_error, "Subaddress major lookahead may not be zero");
  THROW_WALLET_EXCEPTION_IF(major > 0xffffffff, error::wallet_internal_error, "Subaddress major lookahead is too large");
  THROW_WALLET_EXCEPTION_IF(minor == 0, error::wallet_internal_error, "Subaddress minor lookahead may not be zero");
  THROW_WALLET_EXCEPTION_IF(minor > 0xffffffff, error::wallet_internal_error, "Subaddress minor lookahead is too large");
  m_subaddress_lookahead_major = major;
  m_subaddress_lookahead_minor = minor;
}
//----------------------------------------------------------------------------------------------------
/*!
 * \brief Tells if the wallet file is deprecated.
 */
bool wallet2::is_deprecated() const
{
  return is_old_file_format;
}
//----------------------------------------------------------------------------------------------------
void wallet2::set_spent(size_t idx, uint64_t height)
{
  CHECK_AND_ASSERT_THROW_MES(idx < m_transfers.size(), "Invalid index");
  transfer_details &td = m_transfers[idx];
  LOG_PRINT_L2("Setting SPENT at " << height << ": ki " << td.m_key_image << ", amount " << print_money(td.m_amount));
  td.m_spent = true;
  td.m_spent_height = height;
}
//----------------------------------------------------------------------------------------------------
void wallet2::set_unspent(size_t idx)
{
  CHECK_AND_ASSERT_THROW_MES(idx < m_transfers.size(), "Invalid index");
  transfer_details &td = m_transfers[idx];
  LOG_PRINT_L2("Setting UNSPENT: ki " << td.m_key_image << ", amount " << print_money(td.m_amount));
  td.m_spent = false;
  td.m_spent_height = 0;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::is_spent(const transfer_details &td, bool strict) const
{
  if (strict)
  {
    return td.m_spent && td.m_spent_height > 0;
  }
  else
  {
    return td.m_spent;
  }
}
//----------------------------------------------------------------------------------------------------
bool wallet2::is_spent(size_t idx, bool strict) const
{
  CHECK_AND_ASSERT_THROW_MES(idx < m_transfers.size(), "Invalid index");
  const transfer_details &td = m_transfers[idx];
  return is_spent(td, strict);
}
//----------------------------------------------------------------------------------------------------
void wallet2::freeze(size_t idx)
{
  CHECK_AND_ASSERT_THROW_MES(idx < m_transfers.size(), "Invalid transfer_details index");
  transfer_details &td = m_transfers[idx];
  td.m_frozen = true;
}
//----------------------------------------------------------------------------------------------------
void wallet2::thaw(size_t idx)
{
  CHECK_AND_ASSERT_THROW_MES(idx < m_transfers.size(), "Invalid transfer_details index");
  transfer_details &td = m_transfers[idx];
  td.m_frozen = false;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::frozen(size_t idx) const
{
  CHECK_AND_ASSERT_THROW_MES(idx < m_transfers.size(), "Invalid transfer_details index");
  const transfer_details &td = m_transfers[idx];
  return td.m_frozen;
}
//----------------------------------------------------------------------------------------------------
void wallet2::freeze(const crypto::key_image &ki)
{
  freeze(get_transfer_details(ki));
}
//----------------------------------------------------------------------------------------------------
void wallet2::thaw(const crypto::key_image &ki)
{
  thaw(get_transfer_details(ki));
}
//----------------------------------------------------------------------------------------------------
bool wallet2::frozen(const crypto::key_image &ki) const
{
  return frozen(get_transfer_details(ki));
}
//----------------------------------------------------------------------------------------------------
size_t wallet2::get_transfer_details(const crypto::key_image &ki) const
{
  for (size_t idx = 0; idx < m_transfers.size(); ++idx)
  {
    const transfer_details &td = m_transfers[idx];
    if (td.m_key_image_known && td.m_key_image == ki)
      return idx;
  }
  CHECK_AND_ASSERT_THROW_MES(false, "Key image not found");
}
//----------------------------------------------------------------------------------------------------
bool wallet2::frozen(const transfer_details &td) const
{
  return td.m_frozen;
}
//----------------------------------------------------------------------------------------------------
void wallet2::check_acc_out_precomp(const tx_out &o, const crypto::key_derivation &derivation, const std::vector<crypto::key_derivation> &additional_derivations, size_t i, tx_scan_info_t &tx_scan_info) const
{
  hw::device &hwdev = m_account.get_device();
  std::unique_lock hwdev_lock{hwdev};
  hwdev.set_mode(hw::device::mode::TRANSACTION_PARSE);
  crypto::public_key out_key;
  if (const auto* tx_key = std::get_if<txout_to_key>(&o.target))
    out_key = tx_key->key;
  else if (const auto* zarc = std::get_if<cryptonote::tx_out_zyphora>(&o.target))
    out_key = zarc->stealth_address;
  else
  {
     tx_scan_info.error = true;
     LOG_ERROR("wrong type id in transaction out");
     return;
  }
  tx_scan_info.received = is_out_to_acc_precomp(m_subaddresses, out_key, derivation, additional_derivations, i, hwdev);
  if(tx_scan_info.received)
  {
    tx_scan_info.money_transfered = o.amount; // may be 0 for ringct outputs
  }
  else
  {
    tx_scan_info.money_transfered = 0;
  }
  tx_scan_info.error = false;
}
//----------------------------------------------------------------------------------------------------
void wallet2::check_acc_out_precomp(const tx_out &o, const crypto::key_derivation &derivation, const std::vector<crypto::key_derivation> &additional_derivations, size_t i, const is_out_data *is_out_data, tx_scan_info_t &tx_scan_info) const
{
  if (!is_out_data || i >= is_out_data->received.size())
    return check_acc_out_precomp(o, derivation, additional_derivations, i, tx_scan_info);

  tx_scan_info.received = is_out_data->received[i];
  if(tx_scan_info.received)
  {
    tx_scan_info.money_transfered = o.amount; // may be 0 for ringct outputs
  }
  else
  {
    tx_scan_info.money_transfered = 0;
  }
  tx_scan_info.error = false;
}
//----------------------------------------------------------------------------------------------------
void wallet2::check_acc_out_precomp_once(const tx_out &o, const crypto::key_derivation &derivation, const std::vector<crypto::key_derivation> &additional_derivations, size_t i, const is_out_data *is_out_data, tx_scan_info_t &tx_scan_info, bool &already_seen) const
{
  tx_scan_info.received = std::nullopt;
  // The record is reused for every tx public key in the transaction. Clear the
  // error left by an earlier pass (scan_output sets it when an output addressed
  // to us fails to decode), otherwise the next pass would treat that skipped
  // output as a lookup failure and abort the refresh.
  tx_scan_info.error = false;
  if (already_seen)
    return;
  check_acc_out_precomp(o, derivation, additional_derivations, i, is_out_data, tx_scan_info);
  if (tx_scan_info.received)
    already_seen = true;
}
//----------------------------------------------------------------------------------------------------
// HF22: in a mixed tx (native + tx_out_zyphora outputs), the native rct
// ecdhInfo/outPk arrays are COMPACTED to non-zyphora outputs, so a native
// output's slot in those arrays (rct_index) differs from its position in
// tx.vout (vout_index). The amount-encryption key, however, is derived by the
// sender from the VOUT index (generate_output_ephemeral_keys / amount_keys are
// keyed by output_index == vout_index). So we must derive the key from
// key_index (the vout index) while indexing the rct arrays by rct_index (the
// compacted index). For a pure-native tx the two are equal, matching legacy
// behaviour.
static uint64_t decodeRct(const rct::rctSig & rv, const crypto::key_derivation &derivation, unsigned int key_index, unsigned int rct_index, rct::key & mask, hw::device &hwdev)
{
  crypto::secret_key scalar1;
  hwdev.derivation_to_scalar(derivation, key_index, scalar1);
  try
  {
    switch (rv.type)
    {
    case rct::RCTType::Simple:
    case rct::RCTType::Bulletproof:
    case rct::RCTType::Bulletproof2:
    case rct::RCTType::CLSAG:
    case rct::RCTType::BulletproofPlus:
      return rct::decodeRctSimple(rv, rct::sk2rct(scalar1), rct_index, mask, hwdev);
    case rct::RCTType::Full:
      return rct::decodeRct(rv, rct::sk2rct(scalar1), rct_index, mask, hwdev);
    default:
      LOG_ERROR(__func__ << ": Unsupported rct type: " << (int)rv.type);
      return 0;
    }
  }
  catch (const std::exception &e)
  {
    LOG_ERROR("Failed to decode input " << rct_index);
    return 0;
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::scan_output(const cryptonote::transaction &tx, bool miner_tx, const crypto::public_key &tx_pub_key, size_t vout_index, tx_scan_info_t &tx_scan_info, std::vector<tx_money_got_in_out> &tx_money_got_in_outs, std::vector<size_t> &outs, bool pool, bool flash)
{
  THROW_WALLET_EXCEPTION_IF(vout_index >= tx.vout.size(), error::wallet_internal_error, "Invalid vout index");

  // if keys are encrypted, ask for password
  if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only && !m_multisig_rescan_k && !m_background_syncing)
  {
    static std::recursive_mutex password_mutex;
    std::lock_guard lock{password_mutex};

    if (!m_encrypt_keys_after_refresh && !m_processing_background_cache)
    {
      char const flash_reason[] = "(flash output received in pool) - use the refresh command";
      char const pool_reason[]  = "(output received in pool) - use the refresh, then show_transfers command";
      char const block_reason[] = "(output received) - use the refresh command";

      char const *reason = block_reason;
      if (pool) reason = (flash) ? flash_reason : pool_reason;

      std::optional<epee::wipeable_string> pwd = m_callback->on_get_password(reason);
      THROW_WALLET_EXCEPTION_IF(!pwd, error::password_needed, tr("Password is needed to compute key image for incoming BELDEX"));
      THROW_WALLET_EXCEPTION_IF(!verify_password(*pwd), error::password_needed, tr("Invalid password: password is needed to compute key image for incoming BELDEX"));
      decrypt_keys(*pwd);
      m_encrypt_keys_after_refresh = *pwd;
    }
  }

  // ── HF22: privacy token output path ─────────────────────────────────
  if (std::holds_alternative<cryptonote::tx_out_zyphora>(tx.vout[vout_index].target))
  {
    const auto& zout = var::get<cryptonote::tx_out_zyphora>(tx.vout[vout_index].target);

    uint64_t amount = 0;
    crypto::token_id token_id{};
    rct::key amount_mask{}, token_blinding_mask{};

    bool decoded = cryptonote::decode_zyphora_output(
        m_account.get_keys(), zout,
        tx_scan_info.received->derivation, vout_index,
        amount, token_id, amount_mask, token_blinding_mask);

    if (!decoded)
    {
      MERROR("Failed to decode zyphora output at index " << vout_index);
      tx_scan_info.error = true;
      return;
    }

    // Zero-value Zyphora outputs can be created intentionally as deploy/mint
    // padding placeholders. They are not spendable funds, so skip them quietly.
    if (amount == 0)
      return;

    // Key image: I = H_p(stealth_address) * spend_key
    bool r = cryptonote::generate_key_image_helper_precomp(
        m_account.get_keys(), zout.stealth_address,
        tx_scan_info.received->derivation, vout_index,
        tx_scan_info.received->index,
        tx_scan_info.in_ephemeral, tx_scan_info.ki,
        m_account.get_device());
    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error,
        "Failed to generate key image for zyphora output");

    tx_scan_info.money_transfered = amount;
    tx_scan_info.mask             = amount_mask;
    tx_scan_info.token_id         = token_id;
    tx_scan_info.token_mask       = token_blinding_mask;

    THROW_WALLET_EXCEPTION_IF(std::find(outs.begin(), outs.end(), vout_index) != outs.end(),
        error::wallet_internal_error, "Same output cannot be added twice");
    outs.push_back(vout_index);

    uint64_t unlock_time = tx.get_unlock_time(vout_index);
    tx_money_got_in_out entry = {};
    entry.type        = wallet::pay_type::in;
    entry.index       = tx_scan_info.received->index;
    entry.amount      = amount;
    entry.unlock_time = unlock_time;
    entry.token_id    = token_id;
    tx_money_got_in_outs.push_back(entry);

    tx_scan_info.amount      = amount;
    tx_scan_info.unlock_time = unlock_time;
    return;
  }
  // ── Standard BDX output path (txout_to_key) ───────────────────────────────

  if (m_multisig || m_background_syncing/*no spend key*/)
  {
    tx_scan_info.in_ephemeral.pub = var::get<cryptonote::txout_to_key>(tx.vout[vout_index].target).key;
    tx_scan_info.in_ephemeral.sec = crypto::null_skey;
    tx_scan_info.ki = rct::rct2ki(rct::zero());
  }
  else
  {
    bool r = cryptonote::generate_key_image_helper_precomp(m_account.get_keys(), var::get<cryptonote::txout_to_key>(tx.vout[vout_index].target).key, tx_scan_info.received->derivation, vout_index, tx_scan_info.received->index, tx_scan_info.in_ephemeral, tx_scan_info.ki, m_account.get_device());
    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key image");
    THROW_WALLET_EXCEPTION_IF(tx_scan_info.in_ephemeral.pub != var::get<cryptonote::txout_to_key>(tx.vout[vout_index].target).key,
        error::wallet_internal_error, "key_image generated ephemeral public key not matched with output_key");
  }

  THROW_WALLET_EXCEPTION_IF(std::find(outs.begin(), outs.end(), vout_index) != outs.end(), error::wallet_internal_error, "Same output cannot be added twice");
  if (tx_scan_info.money_transfered == 0 && !miner_tx)
  {
    // HF22: native rct ecdhInfo/outPk are compacted to non-zyphora outputs
    // (tx_out_zyphora carry their own commitment), so decodeRct must be
    // indexed by the native-output position, not the vout index.
    size_t rct_index = 0;
    for (size_t k = 0; k < vout_index; ++k)
      if (!std::holds_alternative<cryptonote::tx_out_zyphora>(tx.vout[k].target))
        ++rct_index;
    tx_scan_info.money_transfered = tools::decodeRct(tx.rct_signatures, tx_scan_info.received->derivation, vout_index, rct_index, tx_scan_info.mask, m_account.get_device());
  }

  if (tx_scan_info.money_transfered == 0)
  {
    MERROR("Invalid output amount, skipping");
    tx_scan_info.error = true;
    return;
  }

  outs.push_back(vout_index);
  uint64_t unlock_time = tx.get_unlock_time(vout_index);

  tx_money_got_in_out entry = {};
  entry.type                = wallet::pay_type::in;
  entry.index               = tx_scan_info.received->index;
  entry.amount              = tx_scan_info.money_transfered;
  entry.unlock_time         = unlock_time;

  if (cryptonote::is_coinbase(tx))
  {
    // TODO(doyle): When batched governance comes in, this needs to check that the TX has a governance output, can't assume last one is governance
    if      (vout_index == 0)                  entry.type = wallet::pay_type::miner;
    // else if (vout_index == tx.vout.size() - 1) entry.type = wallet::pay_type::governance;
    else                                       entry.type = wallet::pay_type::master_node;
  }

  tx_money_got_in_outs.push_back(entry);
  tx_scan_info.amount      = tx_scan_info.money_transfered;
  tx_scan_info.unlock_time = unlock_time;
}
//----------------------------------------------------------------------------------------------------
void wallet2::cache_tx_data(const cryptonote::transaction& tx, const crypto::hash &txid, tx_cache_data &tx_cache_data) const
{
  if(!parse_tx_extra(tx.extra, tx_cache_data.tx_extra_fields))
  {
    // Extra may only be partially parsed, it's OK if tx_extra_fields contains public key
    LOG_PRINT_L0("Transaction extra has unsupported format: " << txid);
    if (tx_cache_data.tx_extra_fields.empty())
      return;
  }

  // Don't try to extract tx public key if tx has no ouputs
  const bool is_miner = tx.vin.size() == 1 && std::holds_alternative<cryptonote::txin_gen>(tx.vin[0]);
  if (!is_miner || m_refresh_type != RefreshType::RefreshNoCoinbase)
  {
    const size_t rec_size = is_miner && m_refresh_type == RefreshType::RefreshOptimizeCoinbase ? 1 : tx.vout.size();
    if (!tx.vout.empty())
    {
      // if tx.vout is not empty, we loop through all tx pubkeys
      const std::vector<std::optional<cryptonote::subaddress_receive_info>> rec(rec_size, std::nullopt);

      tx_extra_pub_key pub_key_field;
      size_t pk_index = 0;
      while (find_tx_extra_field_by_type(tx_cache_data.tx_extra_fields, pub_key_field, pk_index++))
        tx_cache_data.primary.push_back({pub_key_field.pub_key, {}, rec});

      // additional tx pubkeys and derivations for multi-destination transfers involving one or more subaddresses
      tx_extra_additional_pub_keys additional_tx_pub_keys;
      if (find_tx_extra_field_by_type(tx_cache_data.tx_extra_fields, additional_tx_pub_keys))
      {
        for (size_t i = 0; i < additional_tx_pub_keys.data.size(); ++i)
          tx_cache_data.additional.push_back({additional_tx_pub_keys.data[i], {}, {}});
      }
    }
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::process_new_transaction(const crypto::hash &txid, const cryptonote::transaction& tx, const std::vector<uint64_t> &o_indices,
    uint64_t height, cryptonote::hf block_version, uint64_t ts, bool miner_tx, bool pool, bool flash, bool double_spend_seen,
    const tx_cache_data &tx_cache_data, std::map<std::pair<uint64_t, uint64_t>, size_t> *output_tracker_cache, bool ignore_callbacks)
{
  if (!tx.is_transfer() || tx.version <= txversion::v1)
    return;

  PERF_TIMER(process_new_transaction);

  // When we scan a token registration, record its chain-validated
  // descriptor (decimal point, ticker) keyed by the token_id we recompute from
  // the descriptor itself. token_id commits the whole descriptor, so a value
  // stored this way is trustworthy without asking the (possibly lying) daemon.
  if (tx.type == cryptonote::txtype::register_privacy_token)
  {
    std::vector<cryptonote::tx_extra_field> extra_fields;
    if (cryptonote::parse_tx_extra(tx.extra, extra_fields))
    {
      for (const auto& field : extra_fields)
      {
        const auto* tdo = std::get_if<cryptonote::tx_extra_token_descriptor_operation>(&field);
        if (!tdo || !tdo->field_is_set(cryptonote::token_field_descriptor))
          continue;
        const crypto::token_id token_id = cryptonote::get_or_calculate_token_id(*tdo);
        if (token_id == crypto::null_tid)
          continue;
        token_cache_entry entry{};
        entry.decimal_point = tdo->descriptor.decimal_point;
        entry.ticker        = tdo->descriptor.ticker;
        m_token_descriptors[token_id] = std::move(entry);
        break; // exactly one registration op per token tx
      }
    }
  }

  // In this function, tx (probably) only contains the base information
  // (that is, the prunable stuff may or may not be included)
  if (!miner_tx && !pool)
    process_unconfirmed(txid, tx, height);

  // NOTE: tx_scan_info contains the decoded amounts from the transaction destined for us
  //       tx_money_got_in_outs contains decoded amounts from the transaction,
  //       that removes amounts from our scanned outputs that got invalidated
  //       i.e. duplicated key images
  std::vector<tx_money_got_in_out> tx_money_got_in_outs;
  tx_money_got_in_outs.reserve(tx.vout.size());
  crypto::public_key tx_pub_key = null_pkey;
  bool notify = false;

  std::vector<tx_extra_field> local_tx_extra_fields;
  if (tx_cache_data.tx_extra_fields.empty())
  {
    if(!parse_tx_extra(tx.extra, local_tx_extra_fields))
    {
      // Extra may only be partially parsed, it's OK if tx_extra_fields contains public key
      LOG_PRINT_L0("Transaction extra has unsupported format: " << txid);
    }
  }
  const std::vector<tx_extra_field> &tx_extra_fields = tx_cache_data.tx_extra_fields.empty() ? local_tx_extra_fields : tx_cache_data.tx_extra_fields;

  // Don't try to extract tx public key if tx has no ouputs
  size_t pk_index = 0;
  std::vector<tx_scan_info_t> tx_scan_info(tx.vout.size());
  std::deque<bool> output_found(tx.vout.size(), false);
  uint64_t total_received_1 = 0;

  // NOTE: This handles the case where you have multiple outputs in the same
  // transaction with duplicated output keys. Unlock times is lost when it's
  // stored into m_transfers so we cannot determine if the entry in m_transfers
  // came from this transaction or a previous transaction.

  // TODO(beldex): This case might be feasible at all where a key image is
  // duplicated in the _same_ tx in different output indexes, because the
  // algorithm for making a key image uses the output index. Investigate, and if
  // it's not feasible to construct a malicious one without absolutely breaking
  // everything in the system then we can delete the code for it.
  using unlock_time_t = uint64_t;
  std::unordered_map<crypto::public_key, unlock_time_t> pk_to_unlock_times;
  std::vector<size_t> outs;

  // NOTE: The earliest index that we detected a TX, where we previously had
  // it as a flash sitting in the mempool was confirmed in this block.
  auto constexpr NO_FLASH_MINED_INDEX           = std::numeric_limits<int64_t>::max();
  auto earliest_flash_got_mined_transfers_index = NO_FLASH_MINED_INDEX;

  while (!tx.vout.empty())
  {
    // if tx.vout is not empty, we loop through all tx pubkeys
    outs.clear();

    tx_extra_pub_key pub_key_field;
    if(!find_tx_extra_field_by_type(tx_extra_fields, pub_key_field, pk_index++))
    {
      if (pk_index > 1)
        break;
      LOG_PRINT_L0("Public key wasn't found in the transaction extra. Skipping transaction " << txid);
      if(!ignore_callbacks && 0 != m_callback)
        m_callback->on_skip_transaction(height, txid, tx);
      break;
    }
    if (!tx_cache_data.primary.empty())
    {
      THROW_WALLET_EXCEPTION_IF(tx_cache_data.primary.size() < pk_index || pub_key_field.pub_key != tx_cache_data.primary[pk_index - 1].pkey,
          error::wallet_internal_error, "tx_cache_data is out of sync");
    }

    tx_pub_key = pub_key_field.pub_key;
    tools::threadpool& tpool = tools::threadpool::getInstance();
    tools::threadpool::waiter waiter;
    const cryptonote::account_keys& keys = m_account.get_keys();
    crypto::key_derivation derivation;

    std::vector<crypto::key_derivation> additional_derivations;
    tx_extra_additional_pub_keys additional_tx_pub_keys;
    const wallet2::is_out_data *is_out_data_ptr = NULL;
    if (tx_cache_data.primary.empty())
    {
      hw::device &hwdev = m_account.get_device();
      std::unique_lock hwdev_lock{hwdev};
      hw::mode_resetter rst{hwdev};

      hwdev.set_mode(hw::device::mode::TRANSACTION_PARSE);
      if (!hwdev.generate_key_derivation(tx_pub_key, keys.m_view_secret_key, derivation))
      {
        MWARNING("Failed to generate key derivation from tx pubkey in " << txid << ", skipping");
        static_assert(sizeof(derivation) == sizeof(rct::key), "Mismatched sizes of key_derivation and rct::key");
        memcpy(&derivation, rct::identity().bytes, sizeof(derivation));
      }

      if (pk_index == 1)
      {
        // additional tx pubkeys and derivations for multi-destination transfers involving one or more subaddresses
        if (find_tx_extra_field_by_type(tx_extra_fields, additional_tx_pub_keys))
        {
          for (size_t i = 0; i < additional_tx_pub_keys.data.size(); ++i)
          {
            additional_derivations.push_back({});
            if (!hwdev.generate_key_derivation(additional_tx_pub_keys.data[i], keys.m_view_secret_key, additional_derivations.back()))
            {
              MWARNING("Failed to generate key derivation from additional tx pubkey in " << txid << ", skipping");
              memcpy(&additional_derivations.back(), rct::identity().bytes, sizeof(crypto::key_derivation));
            }
          }
        }
      }
    }
    else
    {
      THROW_WALLET_EXCEPTION_IF(pk_index - 1 >= tx_cache_data.primary.size(),
          error::wallet_internal_error, "pk_index out of range of tx_cache_data");
      is_out_data_ptr = &tx_cache_data.primary[pk_index - 1];
      derivation = tx_cache_data.primary[pk_index - 1].derivation;
      if (pk_index == 1)
      {
        for (size_t n = 0; n < tx_cache_data.additional.size(); ++n)
        {
          additional_tx_pub_keys.data.push_back(tx_cache_data.additional[n].pkey);
          additional_derivations.push_back(tx_cache_data.additional[n].derivation);
        }
      }
    }

    if (miner_tx && m_refresh_type == RefreshNoCoinbase)
    {
      // assume coinbase isn't for us
      continue;
    }

    // NOTE(beldex): (miner_tx && m_refresh_type == RefreshOptimiseCoinbase) used
    // to be an optimisation step that checks if the first output was destined
    // for us otherwise skip. This is not possible for us because our
    // block-reward now always has more than 1 output, mining, master node
    // and governance rewards which can all have different dest addresses, so we
    // always need to check all outputs.
    if ((tx.vout.size() > 1 && tools::threadpool::getInstance().get_max_concurrency() > 1 && !is_out_data_ptr) ||
        (miner_tx && m_refresh_type == RefreshOptimizeCoinbase))
    {
      for (size_t i = 0; i < tx.vout.size(); ++i)
        tpool.submit(&waiter,
                [&, i] { return check_acc_out_precomp_once(tx.vout[i], derivation, additional_derivations, i,  is_out_data_ptr, tx_scan_info[i], output_found[i]); },
                true);
      waiter.wait(&tpool);

      hw::device &hwdev = m_account.get_device();
      std::unique_lock hwdev_lock{hwdev};
      hwdev.set_mode(hw::device::mode::NONE);
      for (size_t i = 0; i < tx.vout.size(); ++i)
      {
        THROW_WALLET_EXCEPTION_IF(tx_scan_info[i].error, error::acc_outs_lookup_error, tx, tx_pub_key, m_account.get_keys());
        if (tx_scan_info[i].received)
        {
          hwdev.conceal_derivation(tx_scan_info[i].received->derivation, tx_pub_key, additional_tx_pub_keys.data, derivation, additional_derivations);
          scan_output(tx, miner_tx, tx_pub_key, i, tx_scan_info[i], tx_money_got_in_outs, outs, pool, flash);
        }
      }
    }
    else
    {
      for (size_t i = 0; i < tx.vout.size(); ++i)
      {
        check_acc_out_precomp_once(tx.vout[i], derivation, additional_derivations, i, is_out_data_ptr, tx_scan_info[i], output_found[i]);
        THROW_WALLET_EXCEPTION_IF(tx_scan_info[i].error, error::acc_outs_lookup_error, tx, tx_pub_key, m_account.get_keys());
        if (tx_scan_info[i].received)
        {
          hw::device &hwdev = m_account.get_device();
          std::unique_lock hwdev_lock{hwdev};
          hwdev.set_mode(hw::device::mode::NONE);
          hwdev.conceal_derivation(tx_scan_info[i].received->derivation, tx_pub_key, additional_tx_pub_keys.data, derivation, additional_derivations);
          scan_output(tx, miner_tx, tx_pub_key, i, tx_scan_info[i], tx_money_got_in_outs, outs, pool, flash);
        }
      }
    }

    if(!outs.empty())
    {
      //good news - got money! take care about it
      //usually we have only one transfer for user in transaction
      if (!pool)
      {
        THROW_WALLET_EXCEPTION_IF(tx.vout.size() != o_indices.size(), error::wallet_internal_error,
            "transactions outputs size=" + std::to_string(tx.vout.size()) +
            " not match with daemon response size=" + std::to_string(o_indices.size()));

        // we're going to re-process this receive when background sync is disabled
        if (m_background_syncing && m_background_sync_data.txs.find(txid) == m_background_sync_data.txs.end())
        {
          size_t bgs_idx = m_background_sync_data.txs.size();
          background_synced_tx_t bgs_tx = {
            .index_in_background_sync_data = bgs_idx,
            .tx                            = tx,
            .output_indices                = o_indices,
            .height                        = height,
            .block_timestamp               = ts,
            .double_spend_seen             = double_spend_seen
          };
          LOG_PRINT_L2("Adding received tx " << txid << " to background sync data (idx=" << bgs_idx << ")");
          m_background_sync_data.txs.insert({txid, std::move(bgs_tx)});
        }
      }

      for(size_t o: outs)
      {
        THROW_WALLET_EXCEPTION_IF(tx.vout.size() <= o, error::wallet_internal_error, "wrong out in transaction: internal index=" +
                                  std::to_string(o) + ", total_outs=" + std::to_string(tx.vout.size()));

        auto kit = m_pub_keys.find(tx_scan_info[o].in_ephemeral.pub);
        THROW_WALLET_EXCEPTION_IF(kit != m_pub_keys.end() && kit->second >= m_transfers.size(),
            error::wallet_internal_error, std::string("Unexpected transfer index from public key: ")
            + "got " + (kit == m_pub_keys.end() ? "<none>" : boost::lexical_cast<std::string>(kit->second))
            + ", m_transfers.size() is " + boost::lexical_cast<std::string>(m_transfers.size()));

        bool process_transaction = !pool || flash;
        bool unmined_flash       = pool && flash;
        if (kit == m_pub_keys.end())
        {
          uint64_t amount = tx.vout[o].amount ? tx.vout[o].amount : tx_scan_info[o].amount;
          if (process_transaction)
          {
            pk_to_unlock_times[tx_scan_info[o].in_ephemeral.pub] = tx_scan_info[o].unlock_time;

            m_transfers.emplace_back();
            transfer_details& td = m_transfers.back();
            td.m_block_height = height; // NB: will be zero for a flash; we update when the flash tx gets mined
            td.m_internal_output_index = o;
            td.m_global_output_index = unmined_flash ? 0 : o_indices[o]; // flash tx doesn't have this; will get updated when it gets into a block
            td.m_unmined_flash = unmined_flash;
            td.m_was_flash = flash;
            td.m_tx = (const cryptonote::transaction_prefix&)tx;
            td.m_txid = txid;
            td.m_key_image = tx_scan_info[o].ki;
            td.m_key_image_known = !m_watch_only && !m_multisig && !m_background_syncing;
            if (!td.m_key_image_known)
            {
              // we might have cold signed, and have a mapping to key images
              std::unordered_map<crypto::public_key, crypto::key_image>::const_iterator i = m_cold_key_images.find(tx_scan_info[o].in_ephemeral.pub);
              if (i != m_cold_key_images.end())
              {
                td.m_key_image = i->second;
                td.m_key_image_known = true;
              }
            }
            if (m_watch_only)
            {
              // for view wallets, that flag means "we want to request it"
              td.m_key_image_request = true;
            }
            else
            {
              td.m_key_image_request = false;
            }
            td.m_key_image_partial = m_multisig;
            td.m_amount = amount;
            td.m_pk_index = pk_index - 1;
            td.m_subaddr_index = tx_scan_info[o].received->index;
            if (should_expand(tx_scan_info[o].received->index))
              expand_subaddresses(tx_scan_info[o].received->index);
            if (std::holds_alternative<cryptonote::tx_out_zyphora>(tx.vout[o].target))
            {
              // HF22 privacy token output
              td.m_mask       = tx_scan_info[o].mask;
              td.m_rct        = true;
              td.m_token_id   = tx_scan_info[o].token_id;
              td.m_token_mask = tx_scan_info[o].token_mask;
            }
            else if (tx.vout[o].amount == 0)
            {
              td.m_mask = tx_scan_info[o].mask;
              td.m_rct = true;
            }
            else if (miner_tx && tx.version >= txversion::v2_ringct)
            {
              td.m_mask = rct::identity();
              td.m_rct = true;
            }
            else
            {
              td.m_mask = rct::identity();
              td.m_rct = false;
            }
            td.m_frozen = false;
	    set_unspent(m_transfers.size()-1);
            if (td.m_key_image_known)
              m_key_images[td.m_key_image] = m_transfers.size()-1;
            m_pub_keys[tx_scan_info[o].in_ephemeral.pub] = m_transfers.size()-1;
            if (output_tracker_cache)
              (*output_tracker_cache)[std::make_pair(tx.vout[o].amount, td.m_global_output_index)] = m_transfers.size() - 1;
            if (m_multisig)
            {
              THROW_WALLET_EXCEPTION_IF(!m_multisig_rescan_k && m_multisig_rescan_info,
                  error::wallet_internal_error, "NULL m_multisig_rescan_k");
              if (m_multisig_rescan_info && m_multisig_rescan_info->front().size() >= m_transfers.size())
                update_multisig_rescan_info(*m_multisig_rescan_k, *m_multisig_rescan_info, m_transfers.size() - 1);
            }
            if (td.m_token_id != crypto::null_tid)
              LOG_PRINT_L2("Received token: " << td.amount() << " atomic units, token_id " << tools::type_to_hex(td.m_token_id) << ", with tx: " << txid);
            else
              LOG_PRINT_L2("Received money: " << print_money(td.amount()) << ", with tx: " << txid);
            if (!ignore_callbacks && 0 != m_callback)
              m_callback->on_money_received(height, txid, tx, td.m_amount, td.m_subaddr_index, td.m_tx.unlock_time, flash);
          }
          total_received_1 += amount;
          notify = true;
          continue;
        }

        // NOTE: Pre-existing transfer already exists for the output
        auto &transfer = m_transfers[kit->second];
        THROW_WALLET_EXCEPTION_IF(flash && transfer.m_unmined_flash,
                                  error::wallet_internal_error,
                                  "Sanity check failed: A flash tx replacing an pre-existing wallet tx should not be possible; when a "
                                  "transaction is mined flash metadata is dropped and the TX should just be a normal TX");
        THROW_WALLET_EXCEPTION_IF(pool && transfer.m_unmined_flash,
                                  error::wallet_internal_error,
                                  "Sanity check failed: An output replacing a unmined flash output must not be from the pool.");

        // HF22: the sender fully controls the one-time output key, and
        // consensus does not reject duplicates, so the same key can appear
        // once as a native BDX output and again as a token output. Amounts
        // of different assets are incomparable, and the keep/replace logic
        // below overwrites m_amount/m_mask without touching m_token_id --
        // which would turn token units into phantom BDX (or the reverse).
        // Both outputs share one key image, so at most one of them is
        // spendable anyway: keep the record we already have and ignore the
        // cross-asset newcomer.
        if (transfer.m_token_id != tx_scan_info[o].token_id)
        {
          LOG_ERROR("Public key " << tools::type_to_hex(kit->first)
              << " reused across assets: existing "
              << (transfer.m_token_id != crypto::null_tid ? "token" : "BDX") << " output in tx " << transfer.m_txid
              << ", incoming " << (tx_scan_info[o].token_id != crypto::null_tid ? "token" : "BDX")
              << " output in tx " << txid << " ignored");

          auto iter = std::find_if(
              tx_money_got_in_outs.begin(),
              tx_money_got_in_outs.end(),
              [&tx_scan_info,&o](const tx_money_got_in_out& value)
              {
                return value.index == tx_scan_info[o].received->index &&
                  value.amount == tx_scan_info[o].amount &&
                  value.unlock_time == tx_scan_info[o].unlock_time &&
                  value.token_id == tx_scan_info[o].token_id;
              }
            );
          THROW_WALLET_EXCEPTION_IF(iter == tx_money_got_in_outs.end(), error::wallet_internal_error, "Could not find the output we just added, this should never happen");
          tx_money_got_in_outs.erase(iter);
          continue;
        }

        if (transfer.m_spent || transfer.amount() >= tx_scan_info[o].amount)
        {
          if (transfer.amount() > tx_scan_info[o].amount)
          {
            LOG_ERROR("Public key " << tools::type_to_hex(kit->first)
                << " from received " << print_money(tx_scan_info[o].amount) << " output already exists with "
                << (transfer.m_spent ? "spent" : "unspent") << " "
                << print_money(transfer.amount()) << " in tx " << transfer.m_txid << ", received output ignored");
          }

          if (transfer.m_unmined_flash)
          {
            earliest_flash_got_mined_transfers_index = std::min(earliest_flash_got_mined_transfers_index, static_cast<int64_t>(kit->second) /*index in m_transfers*/);
            THROW_WALLET_EXCEPTION_IF(transfer.amount() != tx_scan_info[o].amount, error::wallet_internal_error, "A flash should credit the amount exactly as we recorded it when it arrived in the mempool");
            THROW_WALLET_EXCEPTION_IF(transfer.m_spent, error::wallet_internal_error, "Flash can not be spent before it is mined, this should never happen");

            MINFO("Public key " << tools::type_to_hex(kit->first)
                << " of flash tx " << transfer.m_txid << " (for " << print_money(tx_scan_info[o].amount) << ")"
                << " status updated: now mined in block " << height);

            // We previous had this as a flash, but now it's been mined so update the tx status with the height and output index
            transfer.m_block_height = height;
            transfer.m_global_output_index = o_indices[o];
            transfer.m_unmined_flash = false;
          }

          auto iter = std::find_if(
              tx_money_got_in_outs.begin(),
              tx_money_got_in_outs.end(),
              [&tx_scan_info,&o](const tx_money_got_in_out& value)
              {
                return value.index == tx_scan_info[o].received->index &&
                  value.amount == tx_scan_info[o].amount &&
                  value.unlock_time == tx_scan_info[o].unlock_time &&
                  value.token_id == tx_scan_info[o].token_id; // match the asset too, or a duplicate native output can remove a token entry
              }
            );
          THROW_WALLET_EXCEPTION_IF(iter == tx_money_got_in_outs.end(), error::wallet_internal_error, "Could not find the output we just added, this should never happen");
          tx_money_got_in_outs.erase(iter);
        }
        else if (transfer.m_spent || transfer.amount() >= tx_scan_info[o].amount)
        {
          LOG_ERROR("Public key " << tools::type_to_hex(kit->first)
              << " from received " << print_money(tx_scan_info[o].amount) << " output already exists with "
              << (transfer.m_spent ? "spent" : "unspent") << " "
              << print_money(transfer.amount()) << " in tx " << transfer.m_txid << ", received output ignored");

          auto iter = std::find_if(
              tx_money_got_in_outs.begin(),
              tx_money_got_in_outs.end(),
              [&tx_scan_info,&o](const tx_money_got_in_out& value)
              {
                return value.index == tx_scan_info[o].received->index &&
                  value.amount == tx_scan_info[o].amount &&
                  value.unlock_time == tx_scan_info[o].unlock_time &&
                  value.token_id == tx_scan_info[o].token_id; // match the asset too, or a duplicate native output can remove a token entry
              }
            );

          THROW_WALLET_EXCEPTION_IF(iter == tx_money_got_in_outs.end(), error::wallet_internal_error, "Could not find the output we just added, this should never happen");
          tx_money_got_in_outs.erase(iter);
        }
        else
        {
          LOG_ERROR("Public key " << tools::type_to_hex(kit->first)
              << " from received " << print_money(tx_scan_info[o].amount) << " output already exists with "
              << print_money(transfer.amount()) << ", replacing with new output");

          // The new larger output replaced a previous smaller one
          auto unlock_time_it = pk_to_unlock_times.find(kit->first);
          if (unlock_time_it == pk_to_unlock_times.end())
          {
            // NOTE: This output previously existed in m_transfers before any
            // outputs in this transaction was processed, so we couldn't find.
            // That's fine, we don't need to modify tx_money_got_in_outs.
            //   - 27/09/2018 Doyle
          }
          else
          {
            tx_money_got_in_out smaller_output = {};
            smaller_output.unlock_time = unlock_time_it->second;
            smaller_output.amount = transfer.amount();
            smaller_output.index  = transfer.m_subaddr_index;
            smaller_output.token_id = transfer.m_token_id; // keep the asset so the match below cannot hit a different-asset entry

            auto iter = std::find_if(
                tx_money_got_in_outs.begin(),
                tx_money_got_in_outs.end(),
                [&smaller_output](const tx_money_got_in_out& value)
                {
                  return value.index == smaller_output.index &&
                    value.amount == smaller_output.amount &&
                    value.unlock_time == smaller_output.unlock_time &&
                    value.token_id == smaller_output.token_id; // match the asset too
                }
              );

            // Monero fix - 25/9/2018 rtharp, doyle, maxim
            THROW_WALLET_EXCEPTION_IF(transfer.amount() > iter->amount, error::wallet_internal_error, "Unexpected values of new and old outputs, new output is meant to be larger");
            THROW_WALLET_EXCEPTION_IF(iter == tx_money_got_in_outs.end(), error::wallet_internal_error, "Could not find the output we just added, this should never happen");
            tx_money_got_in_outs.erase(iter);

          }

          auto iter = std::find_if(
              tx_money_got_in_outs.begin(),
              tx_money_got_in_outs.end(),
              [&tx_scan_info, &o](const tx_money_got_in_out& value)
              {
                return value.index == tx_scan_info[o].received->index &&
                  value.amount == tx_scan_info[o].amount &&
                  value.unlock_time == tx_scan_info[o].unlock_time &&
                  value.token_id == tx_scan_info[o].token_id; // match the asset too, or a duplicate native output can remove a token entry
              }
            );
          THROW_WALLET_EXCEPTION_IF(transfer.amount() > iter->amount, error::wallet_internal_error, "Unexpected values of new and old outputs, new output is meant to be larger");
          THROW_WALLET_EXCEPTION_IF(iter == tx_money_got_in_outs.end(), error::wallet_internal_error, "Could not find the output we just added, this should never happen");
          iter->amount -= transfer.amount();

          if (iter->amount == 0)
            tx_money_got_in_outs.erase(iter);

          uint64_t amount = tx.vout[o].amount ? tx.vout[o].amount : tx_scan_info[o].amount;
          uint64_t extra_amount = amount - transfer.amount();
          if (process_transaction)
          {
            transfer.m_block_height = height;
            transfer.m_internal_output_index = o;
            transfer.m_global_output_index = unmined_flash ? 0 : o_indices[o]; // flash tx doesn't have this; will get updated when it gets into a block
            transfer.m_unmined_flash = unmined_flash;
            transfer.m_tx = (const cryptonote::transaction_prefix&)tx;
            transfer.m_txid = txid;
            transfer.m_amount = amount;
            // Same asset (the cross-asset case was rejected above), but the
            // token-id blinding scalar is per-output, so it must follow the
            // replacing output along with the amount and mask.
            transfer.m_token_id   = tx_scan_info[o].token_id;
            transfer.m_token_mask = tx_scan_info[o].token_mask;
            transfer.m_pk_index = pk_index - 1;
            transfer.m_subaddr_index = tx_scan_info[o].received->index;
            if (should_expand(tx_scan_info[o].received->index))
              expand_subaddresses(tx_scan_info[o].received->index);
            if (tx.vout[o].amount == 0)
            {
              transfer.m_mask = tx_scan_info[o].mask;
              transfer.m_rct = true;
            }
            else if (miner_tx && tx.version >= txversion::v2_ringct)
            {
              transfer.m_mask = rct::identity();
              transfer.m_rct = true;
            }
            else
            {
              transfer.m_mask = rct::identity();
              transfer.m_rct = false;
            }
            if (output_tracker_cache)
              (*output_tracker_cache)[std::make_pair(tx.vout[o].amount, transfer.m_global_output_index)] = kit->second;
            if (m_multisig)
            {
              THROW_WALLET_EXCEPTION_IF(!m_multisig_rescan_k && m_multisig_rescan_info,
                  error::wallet_internal_error, "NULL m_multisig_rescan_k");
              if (m_multisig_rescan_info && m_multisig_rescan_info->front().size() >= m_transfers.size())
                update_multisig_rescan_info(*m_multisig_rescan_k, *m_multisig_rescan_info, m_transfers.size() - 1);
            }
            THROW_WALLET_EXCEPTION_IF(transfer.get_public_key() != tx_scan_info[o].in_ephemeral.pub, error::wallet_internal_error, "Inconsistent public keys");
            THROW_WALLET_EXCEPTION_IF(transfer.m_spent, error::wallet_internal_error, "Inconsistent spent status");

            if (transfer.m_token_id != crypto::null_tid)
              LOG_PRINT_L2("Received token: " << transfer.amount() << " atomic units, token_id " << tools::type_to_hex(transfer.m_token_id) << ", with tx: " << txid);
            else
              LOG_PRINT_L2("Received money: " << print_money(transfer.amount()) << ", with tx: " << txid);
            if (!ignore_callbacks && 0 != m_callback)
              m_callback->on_money_received(height, txid, tx, transfer.m_amount, transfer.m_subaddr_index, transfer.m_tx.unlock_time, flash);
          }
          total_received_1 += extra_amount;
          notify = true;
        }
      }
    }
  }

  uint64_t tx_money_spent_in_ins = 0;
  std::optional<uint32_t> subaddr_account;
  std::set<uint32_t> subaddr_indices;
  // check all outputs for spending (compare key images)
  for(auto& in: tx.vin)
  {
    const bool is_native_input = std::holds_alternative<cryptonote::txin_to_key>(in);
    const bool is_zy_input = std::holds_alternative<cryptonote::txin_zy_input>(in);
    if (!is_native_input && !is_zy_input)
      continue;
    auto it = m_key_images.find(get_input_key_image(in));
    if(it != m_key_images.end())
    {
      transfer_details& td = m_transfers[it->second];
      const uint64_t amount = td.amount();
      if (is_native_input)
      {
        const cryptonote::txin_to_key &in_to_key = var::get<cryptonote::txin_to_key>(in);
        if (in_to_key.amount > 0 && in_to_key.amount != td.amount())
        {
          MERROR("Inconsistent amount in tx input: got " << print_money(in_to_key.amount) <<
            ", expected " << print_money(td.amount()));
          // this means:
          //   1) the same output pub key was used as destination multiple times,
          //   2) the wallet set the highest amount among them to transfer_details::m_amount, and
          //   3) the wallet somehow spent that output with an amount smaller than the above amount, causing inconsistency
          td.m_amount = in_to_key.amount;
        }
        tx_money_spent_in_ins += amount;
      }
      else
      {
        LOG_PRINT_L2("Spent token: " << amount << " atomic units, token_id "
            << tools::type_to_hex(td.get_token_id()) << ", with tx: " << txid);
      }
      if (subaddr_account && *subaddr_account != td.m_subaddr_index.major)
        LOG_ERROR("spent funds are from different subaddress accounts; count of incoming/outgoing payments will be incorrect");
      subaddr_account = td.m_subaddr_index.major;
      subaddr_indices.insert(td.m_subaddr_index.minor);
      if (!pool)
      {
        if (is_native_input)
          LOG_PRINT_L2("Spent money: " << print_money(amount) << ", with tx: " << txid);
        set_spent(it->second, height);
        if (!ignore_callbacks && 0 != m_callback)
          m_callback->on_money_spent(height, txid, tx, amount, td.get_token_id(), tx, td.m_subaddr_index);
        if (m_background_syncing && m_background_sync_data.txs.find(txid) == m_background_sync_data.txs.end())
        {
          size_t bgs_idx = m_background_sync_data.txs.size();
          background_synced_tx_t bgs_tx = {
            .index_in_background_sync_data = bgs_idx,
            .tx                            = tx,
            .output_indices                = o_indices,
            .height                        = height,
            .block_timestamp               = ts,
            .double_spend_seen             = double_spend_seen
          };
          LOG_PRINT_L2("Adding spent tx " << txid << " to background sync data (idx=" << bgs_idx << ")");
          m_background_sync_data.txs.insert({txid, std::move(bgs_tx)});
        }
      }
    }

    if (!pool && (m_track_uses || (m_background_syncing && it == m_key_images.end())) && is_native_input)
    {
      PERF_TIMER(track_uses);
      const cryptonote::txin_to_key &in_to_key = var::get<cryptonote::txin_to_key>(in);
      const auto& input_offsets = in_to_key.key_offsets;
      const uint64_t amount = in_to_key.amount;
      std::vector<uint64_t> offsets = cryptonote::relative_output_offsets_to_absolute(input_offsets);
      if (output_tracker_cache)
      {
        for (uint64_t offset: offsets)
        {
          const std::map<std::pair<uint64_t, uint64_t>, size_t>::const_iterator i = output_tracker_cache->find(std::make_pair(amount, offset));
          if (i != output_tracker_cache->end())
          {
            size_t idx = i->second;
            THROW_WALLET_EXCEPTION_IF(idx >= m_transfers.size(), error::wallet_internal_error, "Output tracker cache index out of range");

            if (m_track_uses)
              m_transfers[idx].m_uses.push_back(std::make_pair(height, txid));

            // We'll re-process all txs which *might* be spends when we disable
            // background sync and retrieve the spend key. We don't know if an
            // output is a spend in this tx if we don't know its key image.
            if (m_background_syncing && !m_transfers[idx].m_key_image_known && m_background_sync_data.txs.find(txid) == m_background_sync_data.txs.end())
            {
              size_t bgs_idx = m_background_sync_data.txs.size();
              background_synced_tx_t bgs_tx = {
                .index_in_background_sync_data = bgs_idx,
                .tx                            = tx,
                .output_indices                = o_indices,
                .height                        = height,
                .block_timestamp               = ts,
                .double_spend_seen             = double_spend_seen
              };
              LOG_PRINT_L2("Adding plausible spent tx " << txid << " to background sync data (idx=" << bgs_idx << ")");
              m_background_sync_data.txs.insert({txid, std::move(bgs_tx)});
            }
          }
        }
      }
      else for (transfer_details &td: m_transfers)
      {
        if (amount != in_to_key.amount)
          continue;
        for (uint64_t offset: offsets)
          if (offset == td.m_global_output_index)
          {
            if (m_track_uses)
              td.m_uses.push_back(std::make_pair(height, txid));
            if (m_background_syncing && !td.m_key_image_known && m_background_sync_data.txs.find(txid) == m_background_sync_data.txs.end())
            {
              size_t bgs_idx = m_background_sync_data.txs.size();
              background_synced_tx_t bgs_tx = {
                .index_in_background_sync_data = bgs_idx,
                .tx                            = tx,
                .output_indices                = o_indices,
                .height                        = height,
                .block_timestamp               = ts,
                .double_spend_seen             = double_spend_seen
              };
              LOG_PRINT_L2("Adding plausible spent tx " << txid << " to background sync data (idx=" << bgs_idx << ")");
              m_background_sync_data.txs.insert({txid, std::move(bgs_tx)});
            }
          }
      }
    }
  }

  uint64_t fee = miner_tx ? 0 : tx.version == txversion::v1 ? tx_money_spent_in_ins - get_outs_money_amount(tx) : tx.rct_signatures.txnFee;

  if (tx_money_spent_in_ins > 0 && !pool)
  {
    uint64_t self_received = std::accumulate<decltype(tx_money_got_in_outs.begin()), uint64_t>(tx_money_got_in_outs.begin(), tx_money_got_in_outs.end(), 0,
      [&subaddr_account] (uint64_t acc, const tx_money_got_in_out& p)
      {
        if (p.token_id != crypto::null_tid) return acc;
        return acc + (p.index.major == *subaddr_account ? p.amount : 0);
      });
    process_outgoing(txid, tx, height, ts, tx_money_spent_in_ins, self_received, *subaddr_account, subaddr_indices);
    // if sending to yourself at the same subaddress account, set the outgoing payment amount to 0 so that it's less confusing
    if (tx_money_spent_in_ins == self_received + fee)
    {
      auto i = m_confirmed_txs.find(txid);
      THROW_WALLET_EXCEPTION_IF(i == m_confirmed_txs.end(), error::wallet_internal_error,
        "confirmed tx wasn't found: " + tools::type_to_hex(txid));
      i->second.m_change = self_received;
    }
  }

  // remove change sent to the spending subaddress account from the list of received funds
  uint64_t sub_change = 0;
  for (auto i = tx_money_got_in_outs.begin(); i != tx_money_got_in_outs.end();)
  {
    if (subaddr_account && i->index.major == *subaddr_account && i->token_id == crypto::null_tid)
    {
      sub_change += i->amount;
      i = tx_money_got_in_outs.erase(i);
    }
    else
      ++i;
  }

  // HF22: Also suppress token change outputs sent back to the spending account.
  // Token amounts are in different units so we don't add them to sub_change;
  // instead we track them separately so the consistency check stays valid.
  uint64_t token_sub_change = 0;
  for (auto i = tx_money_got_in_outs.begin(); i != tx_money_got_in_outs.end();)
  {
    if (subaddr_account && i->index.major == *subaddr_account && i->token_id != crypto::null_tid)
    {
      token_sub_change += i->amount;
      i = tx_money_got_in_outs.erase(i);
    }
    else
      ++i;
  }

  // create payment_details for each incoming transfer to a subaddress index
  crypto::hash payment_id = null_hash;
  if (tx_money_got_in_outs.size() > 0 || earliest_flash_got_mined_transfers_index != NO_FLASH_MINED_INDEX)
  {
    tx_extra_nonce extra_nonce;
    if (find_tx_extra_field_by_type(tx_extra_fields, extra_nonce))
    {
      crypto::hash8 payment_id8 = null_hash8;
      if(get_encrypted_payment_id_from_tx_extra_nonce(extra_nonce.nonce, payment_id8))
      {
        // We got a payment ID to go with this tx
        LOG_PRINT_L2("Found encrypted payment ID: " << payment_id8);
        MINFO("Consider using subaddresses instead of encrypted payment IDs");
        if (tx_pub_key != null_pkey)
        {
          if (!m_account.get_device().decrypt_payment_id(payment_id8, tx_pub_key, m_account.get_keys().m_view_secret_key))
          {
            LOG_PRINT_L0("Failed to decrypt payment ID: " << payment_id8);
          }
          else
          {
            LOG_PRINT_L2("Decrypted payment ID: " << payment_id8);
            // put the 64 bit decrypted payment id in the first 8 bytes
            memcpy(payment_id.data, payment_id8.data, 8);
            // rest is already 0, but guard against code changes above
            memset(payment_id.data + 8, 0, 24);
          }
        }
        else
        {
          LOG_PRINT_L1("No public key found in tx, unable to decrypt payment id");
        }
      }
      else if (get_payment_id_from_tx_extra_nonce(extra_nonce.nonce, payment_id))
      {
        bool ignore = block_version >= IGNORE_LONG_PAYMENT_ID_FROM_BLOCK_VERSION;
        if (ignore)
        {
          LOG_PRINT_L2("Found unencrypted payment ID in tx " << txid << " (ignored)");
          MWARNING("Found OBSOLETE AND IGNORED unencrypted payment ID: these are bad for confidentiality, use subaddresses instead");
          payment_id = crypto::null_hash;
        }
        else
        {
          LOG_PRINT_L2("Found unencrypted payment ID: " << payment_id);
          MWARNING("Found unencrypted payment ID: these are bad for confidentiality, consider using subaddresses instead");
        }
      }
    }
  }

  if (tx_money_got_in_outs.size() > 0)
  {
    uint64_t total_received_2 = sub_change + token_sub_change;
    for (const auto& i : tx_money_got_in_outs)
      total_received_2 += i.amount;

    if (total_received_1 != total_received_2)
    {
      const el::Level level = el::Level::Warning;
      MCLOG_RED(level, "global", "**********************************************************************");
      MCLOG_RED(level, "global", "Consistency failure in amounts received");
      MCLOG_RED(level, "global", "Check transaction " << txid);
      MCLOG_RED(level, "global", "**********************************************************************");
      exit(1);
      return;
    }

    bool all_same = true;
    for (const auto& i : tx_money_got_in_outs)
    {
      payment_details payment;
      payment.m_tx_hash       = txid;
      payment.m_fee           = fee;
      payment.m_amount        = i.amount;
      payment.m_block_height  = height;
      payment.m_unlock_time   = i.unlock_time;
      payment.m_timestamp     = ts;
      payment.m_subaddr_index = i.index;
      payment.m_type          = i.type;
      payment.m_unmined_flash = pool && flash;
      payment.m_was_flash     = flash;
      payment.m_token_id      = i.token_id;
      if (pool && !flash) {
        if (emplace_or_replace(m_unconfirmed_payments, payment_id, pool_payment_details{payment, double_spend_seen}))
          all_same = false;
        if (0 != m_callback)
          m_callback->on_unconfirmed_money_received(height, txid, tx, payment.m_amount, payment.m_subaddr_index, payment.m_token_id);
      }
      else
        m_payments.emplace(payment_id, payment);
      LOG_PRINT_L2("Payment found in " << (pool ? flash ? "flash pool" : "pool" : "block") << ": " << payment_id << " / " << payment.m_tx_hash << " / " << payment.m_amount);
    }

    // if it's a pool tx and we already had it, don't notify again
    if (pool && all_same)
      notify = false;
  }

  if (earliest_flash_got_mined_transfers_index != NO_FLASH_MINED_INDEX) {
    // If a flash tx that we already knew about moved from the mempool into a block then we have to
    // go back and fix up the heights in the payment_details because they'll have been set to 0 from
    // the initial flash.
    auto range = m_payments.equal_range(payment_id);
    for (auto it = range.first; it != range.second; ++it)
    {
      auto &pd = it->second;
      if (pd.m_tx_hash == txid && pd.m_unmined_flash)
      {
        pd.m_block_height = height;
        pd.m_unmined_flash = false;
      }
    }

    // All transfers from the earliest confirmed flash iterator needs to be
    // re-sorted since the flash was confirmed in the mempool and inserted
    // into our transfers container, but, it now has a output index assigned to
    // it, so it should be sorted via its real index. (Code that
    // uses m_transfers expects this)
    std::sort(m_transfers.begin() + earliest_flash_got_mined_transfers_index,
              m_transfers.end(),
              [](transfer_details const &a, transfer_details const &b) {
                return a.m_global_output_index < b.m_global_output_index;
              });

    // Update the weak indices the wallet holds into the transfers container
    size_t real_transfers_index = earliest_flash_got_mined_transfers_index;
    for (auto it = m_transfers.begin() + earliest_flash_got_mined_transfers_index;
         it != m_transfers.end();
         it++, real_transfers_index++)
    {
      m_key_images[it->m_key_image]    = real_transfers_index;
      m_pub_keys[it->get_public_key()] = real_transfers_index;
    }
  }

  if (notify)
  {
    if (auto tx_notify = m_tx_notify)
      tx_notify->notify("%s", tools::type_to_hex(txid));
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::process_unconfirmed(const crypto::hash &txid, const cryptonote::transaction& tx, uint64_t height)
{
  if (m_unconfirmed_txs.empty())
    return;

  auto unconf_it = m_unconfirmed_txs.find(txid);
  if(unconf_it != m_unconfirmed_txs.end()) {
    if (store_tx_info()) {
      try {
        m_confirmed_txs.insert(std::make_pair(txid, confirmed_transfer_details(unconf_it->second, height)));
      }
      catch (...) {
        // can fail if the tx has unexpected input types
        LOG_PRINT_L0("Failed to add outgoing transaction to confirmed transaction map");
      }
    }
    m_unconfirmed_txs.erase(unconf_it);
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::process_outgoing(const crypto::hash &txid, const cryptonote::transaction &tx, uint64_t height, uint64_t ts, uint64_t spent, uint64_t received, uint32_t subaddr_account, const std::set<uint32_t>& subaddr_indices)
{
  std::pair<std::unordered_map<crypto::hash, confirmed_transfer_details>::iterator, bool> entry = m_confirmed_txs.insert(std::make_pair(txid, confirmed_transfer_details()));
  // fill with the info we know, some info might already be there
  if (entry.second)
  {
    // this case will happen if the tx is from our outputs, but was sent by another
    // wallet (eg, we're a cold wallet and the hot wallet sent it). For RCT transactions,
    // we only see 0 input amounts, so have to deduce amount out from other parameters.
    entry.first->second.m_amount_in = spent;
    if (tx.version == txversion::v1)
      entry.first->second.m_amount_out = get_outs_money_amount(tx);
    else
      entry.first->second.m_amount_out = spent - tx.rct_signatures.txnFee;
    entry.first->second.m_change = received;

    std::vector<tx_extra_field> tx_extra_fields;
    parse_tx_extra(tx.extra, tx_extra_fields); // ok if partially parsed
    tx_extra_nonce extra_nonce;
    if (find_tx_extra_field_by_type(tx_extra_fields, extra_nonce))
    {
      // we do not care about failure here
      get_payment_id_from_tx_extra_nonce(extra_nonce.nonce, entry.first->second.m_payment_id);
    }
    entry.first->second.m_subaddr_account = subaddr_account;
    entry.first->second.m_subaddr_indices = subaddr_indices;
    entry.first->second.m_pay_type = wallet::pay_type_from_tx(tx);
  }

  entry.first->second.m_rings.clear();
  for (const auto &in: tx.vin)
  {
    if (const auto* txin = std::get_if<cryptonote::txin_to_key>(&in))
      entry.first->second.m_rings.push_back(std::make_pair(txin->k_image, txin->key_offsets));
    else if (const auto* zy_in = std::get_if<cryptonote::txin_zy_input>(&in))
      entry.first->second.m_rings.push_back(std::make_pair(zy_in->k_image, zy_in->key_offsets));
  }
  entry.first->second.m_block_height = height;
  entry.first->second.m_timestamp = ts;
  entry.first->second.m_unlock_time = tx.unlock_time;
  entry.first->second.m_unlock_times = tx.output_unlock_times;

  add_rings(tx);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::should_skip_block(const cryptonote::block &b, uint64_t height) const
{
  // seeking only for blocks that are not older then the wallet creation time plus 1 day. 1 day is for possible user incorrect time setup
  return !(b.timestamp + 60*60*24 > m_account.get_createtime() && height >= m_refresh_from_block_height);
}
//----------------------------------------------------------------------------------------------------
void wallet2::process_new_blockchain_entry(const cryptonote::block& b, const cryptonote::block_complete_entry& bche, const parsed_block &parsed_block, const crypto::hash& bl_id, uint64_t height, const std::vector<tx_cache_data> &tx_cache_data, size_t tx_cache_data_offset, std::map<std::pair<uint64_t, uint64_t>, size_t> *output_tracker_cache)
{
  THROW_WALLET_EXCEPTION_IF(bche.txs.size() + 1 != parsed_block.o_indices["indices"].size(), error::wallet_internal_error,
      "block transactions=" + std::to_string(bche.txs.size()) +
      " not match with daemon response size=" + std::to_string(parsed_block.o_indices["indices"].size()));

  //handle transactions from new block

  //optimization: seeking only for blocks that are not older then the wallet creation time plus 1 day. 1 day is for possible user incorrect time setup
  if (!should_skip_block(b, height))
  {
    auto miner_tx_handle_time_start = std::chrono::steady_clock::now();
    if (m_refresh_type != RefreshNoCoinbase)
      process_new_transaction(get_transaction_hash(b.miner_tx), b.miner_tx, parsed_block.o_indices["indices"][0]["indices"].get<std::vector<uint64_t>>(), height, b.major_version, b.timestamp, true, false, false, false, tx_cache_data[tx_cache_data_offset], output_tracker_cache);
    ++tx_cache_data_offset;
    auto miner_tx_handle_time_duration = std::chrono::steady_clock::now() - miner_tx_handle_time_start;

    auto txs_handle_time_start = std::chrono::steady_clock::now();
    THROW_WALLET_EXCEPTION_IF(bche.txs.size() != b.tx_hashes.size(), error::wallet_internal_error, "Wrong amount of transactions for block");
    THROW_WALLET_EXCEPTION_IF(bche.txs.size() != parsed_block.txes.size(), error::wallet_internal_error, "Wrong amount of transactions for block");
    for (size_t idx = 0; idx < b.tx_hashes.size(); ++idx)
    {
      process_new_transaction(b.tx_hashes[idx], parsed_block.txes[idx], parsed_block.o_indices["indices"][idx+1]["indices"].get<std::vector<uint64_t>>(), height, b.major_version, b.timestamp, false, false, false, false, tx_cache_data[tx_cache_data_offset++], output_tracker_cache);
    }
    auto txs_handle_time_duration = std::chrono::steady_clock::now() - txs_handle_time_start;
    m_last_block_reward = cryptonote::get_outs_money_amount(b.miner_tx);

    if (height > 0 && ((height % 2000) == 0))
      LOG_PRINT_L0("Blockchain sync progress: " << bl_id << ", height " << height);

    LOG_PRINT_L2("Processed block: " << bl_id << ", height " << height << ", " <<  tools::friendly_duration(miner_tx_handle_time_duration + txs_handle_time_duration) << "(" << tools::friendly_duration(miner_tx_handle_time_duration) << "/" << tools::friendly_duration(txs_handle_time_duration) <<")ms");
  }else
  {
    if (!(height % 128))
      LOG_PRINT_L2( "Skipped block by timestamp, height: " << height << ", block time " << b.timestamp << ", account time " << m_account.get_createtime());
  }
  m_blockchain.push_back(bl_id);
  m_cached_height++;
  if (0 != m_callback)
    m_callback->on_new_block(height, b);
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_short_chain_history(std::list<crypto::hash>& ids, uint64_t granularity) const
{
  size_t i = 0;
  size_t current_multiplier = 1;
  size_t blockchain_size = std::max((size_t)(m_blockchain.size() / granularity * granularity), m_blockchain.offset());
  size_t sz = blockchain_size - m_blockchain.offset();
  if(!sz)
  {
    ids.push_back(m_blockchain.genesis());
    return;
  }
  size_t current_back_offset = 1;
  bool base_included = false;
  while(current_back_offset < sz)
  {
    ids.push_back(m_blockchain[m_blockchain.offset() + sz-current_back_offset]);
    if(sz-current_back_offset == 0)
      base_included = true;
    if(i < 10)
    {
      ++current_back_offset;
    }else
    {
      current_back_offset += current_multiplier *= 2;
    }
    ++i;
  }
  if(!base_included)
    ids.push_back(m_blockchain[m_blockchain.offset()]);
  if(m_blockchain.offset())
    ids.push_back(m_blockchain.genesis());
}
//----------------------------------------------------------------------------------------------------
void wallet2::parse_block_round(const cryptonote::blobdata &blob, cryptonote::block &bl, crypto::hash &bl_id, bool &error) const
{
  error = !cryptonote::parse_and_validate_block_from_blob(blob, bl, bl_id);
}
//----------------------------------------------------------------------------------------------------
void wallet2::pull_blocks(uint64_t start_height, uint64_t& blocks_start_height, const std::list<crypto::hash>& short_chain_history, std::vector<cryptonote::block_complete_entry>& blocks, std::vector<cryptonote::rpc::GET_BLOCKS_BIN::block_output_indices>& o_indices, uint64_t& current_height)
{
  cryptonote::rpc::GET_BLOCKS_BIN::request req{};
  cryptonote::rpc::GET_BLOCKS_BIN::response res{};
  req.block_ids = short_chain_history;

  MDEBUG("Pulling blocks: start_height " << start_height);

  req.prune = true;
  req.start_height = start_height;
  req.no_miner_tx = m_refresh_type == RefreshNoCoinbase;
  bool r = invoke_http<rpc::GET_BLOCKS_BIN>(req, res);
  THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "getblocks.bin");
  THROW_WALLET_EXCEPTION_IF(res.status == rpc::STATUS_BUSY, error::daemon_busy, "getblocks.bin");
  THROW_WALLET_EXCEPTION_IF(res.status != rpc::STATUS_OK, error::get_blocks_error, get_rpc_status(res.status));
  THROW_WALLET_EXCEPTION_IF(res.blocks.size() != res.output_indices.size(), error::wallet_internal_error,
      "mismatched blocks (" + boost::lexical_cast<std::string>(res.blocks.size()) + ") and output_indices (" +
      boost::lexical_cast<std::string>(res.output_indices.size()) + ") sizes from daemon");

  blocks_start_height = res.start_height;
  blocks = std::move(res.blocks);
  o_indices = std::move(res.output_indices);
  current_height = res.current_height;

  MDEBUG("Pulled blocks: blocks_start_height " << blocks_start_height << ", count " << blocks.size()
      << ", height " << blocks_start_height + blocks.size() << ", node height " << res.current_height);
}
//----------------------------------------------------------------------------------------------------
void wallet2::pull_hashes(uint64_t start_height, uint64_t &blocks_start_height, const std::list<crypto::hash> &short_chain_history, std::vector<crypto::hash> &hashes)
{
  cryptonote::rpc::GET_HASHES_BIN::request req{};
  cryptonote::rpc::GET_HASHES_BIN::response res{};
  req.block_ids = short_chain_history;

  req.start_height = start_height;
  bool r = invoke_http<rpc::GET_HASHES_BIN>(req, res);
  THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "gethashes.bin");
  THROW_WALLET_EXCEPTION_IF(res.status == rpc::STATUS_BUSY, error::daemon_busy, "gethashes.bin");
  THROW_WALLET_EXCEPTION_IF(res.status != rpc::STATUS_OK, error::get_hashes_error, get_rpc_status(res.status));

  blocks_start_height = res.start_height;
  hashes = std::move(res.m_block_ids);
}
//----------------------------------------------------------------------------------------------------
void wallet2::process_parsed_blocks(uint64_t start_height, const std::vector<cryptonote::block_complete_entry> &blocks, const std::vector<parsed_block> &parsed_blocks, uint64_t& blocks_added, std::map<std::pair<uint64_t, uint64_t>, size_t> *output_tracker_cache)
{
  size_t current_index = start_height;
  blocks_added = 0;

  THROW_WALLET_EXCEPTION_IF(blocks.size() != parsed_blocks.size(), error::wallet_internal_error, "size mismatch");
  THROW_WALLET_EXCEPTION_IF(!m_blockchain.is_in_bounds(current_index), error::out_of_hashchain_bounds_error);

  tools::threadpool& tpool = tools::threadpool::getInstance();
  tools::threadpool::waiter waiter;

  size_t num_txes = 0;
  std::vector<tx_cache_data> tx_cache_data;
  for (size_t i = 0; i < blocks.size(); ++i)
    num_txes += 1 + parsed_blocks[i].txes.size();
  tx_cache_data.resize(num_txes);
  size_t txidx = 0;
  for (size_t i = 0; i < blocks.size(); ++i)
  {
    THROW_WALLET_EXCEPTION_IF(parsed_blocks[i].txes.size() != parsed_blocks[i].block.tx_hashes.size(),
        error::wallet_internal_error, "Mismatched parsed_blocks[i].txes.size() and parsed_blocks[i].block.tx_hashes.size()");
    if (should_skip_block(parsed_blocks[i].block, start_height + i))
    {
      txidx += 1 + parsed_blocks[i].block.tx_hashes.size();
      continue;
    }
    if (m_refresh_type != RefreshNoCoinbase)
      tpool.submit(&waiter, [&, i, txidx](){ cache_tx_data(parsed_blocks[i].block.miner_tx, get_transaction_hash(parsed_blocks[i].block.miner_tx), tx_cache_data[txidx]); });
    ++txidx;
    for (size_t idx = 0; idx < parsed_blocks[i].txes.size(); ++idx)
    {
      tpool.submit(&waiter, [&, i, idx, txidx](){ cache_tx_data(parsed_blocks[i].txes[idx], parsed_blocks[i].block.tx_hashes[idx], tx_cache_data[txidx]); });
      ++txidx;
    }
  }
  THROW_WALLET_EXCEPTION_IF(txidx != num_txes, error::wallet_internal_error, "txidx does not match tx_cache_data size");
  waiter.wait(&tpool);

  hw::device &hwdev =  m_account.get_device();
  hw::mode_resetter rst{hwdev};
  hwdev.set_mode(hw::device::mode::TRANSACTION_PARSE);
  const cryptonote::account_keys &keys = m_account.get_keys();

  auto gender = [&](wallet2::is_out_data &iod) {
    if (!hwdev.generate_key_derivation(iod.pkey, keys.m_view_secret_key, iod.derivation))
    {
      MWARNING("Failed to generate key derivation from tx pubkey, skipping");
      static_assert(sizeof(iod.derivation) == sizeof(rct::key), "Mismatched sizes of key_derivation and rct::key");
      memcpy(&iod.derivation, rct::identity().bytes, sizeof(iod.derivation));
    }
  };

  for (size_t i = 0; i < tx_cache_data.size(); ++i)
  {
    if (tx_cache_data[i].empty())
      continue;
    tpool.submit(&waiter, [&hwdev, &gender, &tx_cache_data, i]() {
      auto &slot = tx_cache_data[i];
      std::unique_lock hwdev_lock{hwdev};
      for (auto &iod: slot.primary)
        gender(iod);
      for (auto &iod: slot.additional)
        gender(iod);
    }, true);
  }
  waiter.wait(&tpool);

  auto geniod = [&](const cryptonote::transaction &tx, size_t n_vouts, size_t txidx) {
    for (size_t k = 0; k < n_vouts; ++k)
    {
      const auto &o = tx.vout[k];

      // Determine the pubkey for ownership check.
      // txout_to_key  → use .key (BDX)
      // tx_out_zyphora → use .stealth_address (HF22 privacy token)
      // Other types (txout_to_script etc.) → skip
      const crypto::public_key *key_ptr = nullptr;
      if (std::holds_alternative<cryptonote::txout_to_key>(o.target))
        key_ptr = &var::get<cryptonote::txout_to_key>(o.target).key;
      else if (std::holds_alternative<cryptonote::tx_out_zyphora>(o.target))
        key_ptr = &var::get<cryptonote::tx_out_zyphora>(o.target).stealth_address;

      if (!key_ptr)
        continue;

      std::vector<crypto::key_derivation> additional_derivations;
      additional_derivations.reserve(tx_cache_data[txidx].additional.size());
      for (const auto &iod: tx_cache_data[txidx].additional)
        additional_derivations.push_back(iod.derivation);

      for (size_t l = 0; l < tx_cache_data[txidx].primary.size(); ++l)
      {
        THROW_WALLET_EXCEPTION_IF(tx_cache_data[txidx].primary[l].received.size() != n_vouts,
            error::wallet_internal_error, "Unexpected received array size");
        tx_cache_data[txidx].primary[l].received[k] =
            is_out_to_acc_precomp(m_subaddresses, *key_ptr,
                                   tx_cache_data[txidx].primary[l].derivation,
                                   additional_derivations, k, hwdev);
        additional_derivations.clear();
      }
    }
  };

  txidx = 0;
  for (size_t i = 0; i < blocks.size(); ++i)
  {
    if (should_skip_block(parsed_blocks[i].block, start_height + i))
    {
      txidx += 1 + parsed_blocks[i].block.tx_hashes.size();
      continue;
    }

    if (m_refresh_type != RefreshType::RefreshNoCoinbase)
    {
      THROW_WALLET_EXCEPTION_IF(txidx >= tx_cache_data.size(), error::wallet_internal_error, "txidx out of range");
      const size_t n_vouts = m_refresh_type == RefreshType::RefreshOptimizeCoinbase ? 1 : parsed_blocks[i].block.miner_tx.vout.size();
      tpool.submit(&waiter, [&, i, n_vouts, txidx](){ geniod(parsed_blocks[i].block.miner_tx, n_vouts, txidx); }, true);
    }
    ++txidx;
    for (size_t j = 0; j < parsed_blocks[i].txes.size(); ++j)
    {
      THROW_WALLET_EXCEPTION_IF(txidx >= tx_cache_data.size(), error::wallet_internal_error, "txidx out of range");
      tpool.submit(&waiter, [&, i, j, txidx](){ geniod(parsed_blocks[i].txes[j], parsed_blocks[i].txes[j].vout.size(), txidx); }, true);
      ++txidx;
    }
  }
  THROW_WALLET_EXCEPTION_IF(txidx != tx_cache_data.size(), error::wallet_internal_error, "txidx did not reach expected value");
  waiter.wait(&tpool);
  hwdev.set_mode(hw::device::mode::NONE);

  size_t tx_cache_data_offset = 0;
  for (size_t i = 0; i < blocks.size(); ++i)
  {
    const crypto::hash &bl_id = parsed_blocks[i].hash;
    const cryptonote::block &bl = parsed_blocks[i].block;

    if(current_index >= m_blockchain.size())
    {
      process_new_blockchain_entry(bl, blocks[i], parsed_blocks[i], bl_id, current_index, tx_cache_data, tx_cache_data_offset, output_tracker_cache);
      ++blocks_added;
    }
    else if(bl_id != m_blockchain[current_index])
    {
      //split detected here !!!
      THROW_WALLET_EXCEPTION_IF(current_index == start_height, error::wallet_internal_error,
        "wrong daemon response: split starts from the first block in response " + tools::type_to_hex(bl_id) +
        " (height " + std::to_string(start_height) + "), local block id at this height: " +
        tools::type_to_hex(m_blockchain[current_index]));

      handle_reorg(current_index, output_tracker_cache);
      process_new_blockchain_entry(bl, blocks[i], parsed_blocks[i], bl_id, current_index, tx_cache_data, tx_cache_data_offset, output_tracker_cache);
    }
    else
    {
      LOG_PRINT_L2("Block is already in blockchain: " << tools::type_to_hex(bl_id));
    }
    ++current_index;
    tx_cache_data_offset += 1 + parsed_blocks[i].txes.size();
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::refresh(bool trusted_daemon)
{
  uint64_t blocks_fetched = 0;
  refresh(trusted_daemon, 0, blocks_fetched);
}
//----------------------------------------------------------------------------------------------------
void wallet2::refresh(bool trusted_daemon, uint64_t start_height, uint64_t & blocks_fetched)
{
  bool received_money = false;
  refresh(trusted_daemon, start_height, blocks_fetched, received_money);
}
//----------------------------------------------------------------------------------------------------
void wallet2::pull_and_parse_next_blocks(uint64_t start_height, uint64_t &blocks_start_height, std::list<crypto::hash> &short_chain_history, const std::vector<cryptonote::block_complete_entry> &prev_blocks, const std::vector<parsed_block> &prev_parsed_blocks, std::vector<cryptonote::block_complete_entry> &blocks, std::vector<parsed_block> &parsed_blocks, bool &last, bool &error, std::exception_ptr &exception)
{
  error = false;
  last = false;
  exception = NULL;

  try
  {
    drop_from_short_history(short_chain_history, 3);

    THROW_WALLET_EXCEPTION_IF(prev_blocks.size() != prev_parsed_blocks.size(), error::wallet_internal_error, "size mismatch");

    // prepend the last 3 blocks, should be enough to guard against a block or two's reorg
    auto s = std::next(prev_parsed_blocks.rbegin(), std::min((size_t)3, prev_parsed_blocks.size())).base();
    for (; s != prev_parsed_blocks.end(); ++s)
    {
      short_chain_history.push_front(s->hash);
    }

    // pull the new blocks
    std::vector<cryptonote::rpc::GET_BLOCKS_BIN::block_output_indices> o_indices;
    uint64_t current_height;
    pull_blocks(start_height, blocks_start_height, short_chain_history, blocks, o_indices, current_height);
    THROW_WALLET_EXCEPTION_IF(blocks.size() != o_indices.size(), error::wallet_internal_error, "Mismatched sizes of blocks and o_indices");

    tools::threadpool& tpool = tools::threadpool::getInstance();
    tools::threadpool::waiter waiter;
    parsed_blocks.resize(blocks.size());
    for (size_t i = 0; i < blocks.size(); ++i)
      tpool.submit(&waiter,
              [&, i] { return parse_block_round(blocks[i].block, parsed_blocks[i].block, parsed_blocks[i].hash, parsed_blocks[i].error); },
              true);
    waiter.wait(&tpool);
    for (size_t i = 0; i < blocks.size(); ++i)
    {
      if (parsed_blocks[i].error)
      {
        error = true;
        break;
      }
      // TODO sean -> parsed_blocks o_indices is now a nlohmann::json and o_indices is the struct from the binary
      parsed_blocks[i].o_indices = std::move(o_indices[i]);
    }

    std::mutex error_lock;
    for (size_t i = 0; i < blocks.size(); ++i)
    {
      parsed_blocks[i].txes.resize(blocks[i].txs.size());
      for (size_t j = 0; j < blocks[i].txs.size(); ++j)
      {
        tpool.submit(&waiter, [&, i, j](){
          if (!parse_and_validate_tx_base_from_blob(blocks[i].txs[j], parsed_blocks[i].txes[j]))
          {
            std::lock_guard lock{error_lock};
            error = true;
          }
        }, true);
      }
    }
    waiter.wait(&tpool);
    last = !blocks.empty() && cryptonote::get_block_height(parsed_blocks.back().block) + 1 == current_height;
  }
  catch(...)
  {
    error = true;
  }
}

void wallet2::remove_obsolete_pool_txs(const std::vector<crypto::hash> &tx_hashes)
{
  // remove pool txes to us that aren't in the pool anymore
  std::unordered_multimap<crypto::hash, wallet2::pool_payment_details>::iterator uit = m_unconfirmed_payments.begin();
  while (uit != m_unconfirmed_payments.end())
  {
    const crypto::hash &txid = uit->second.m_pd.m_tx_hash;
    bool found = false;
    for (const auto &it2: tx_hashes)
    {
      if (it2 == txid)
      {
        found = true;
        break;
      }
    }
    auto pit = uit++;
    if (!found)
    {
      MDEBUG("Removing " << txid << " from unconfirmed payments, not found in pool");
      m_unconfirmed_payments.erase(pit);
      if (0 != m_callback)
        m_callback->on_pool_tx_removed(txid);
    }
  }
}
//----------------------------------------------------------------------------------------------------
bool wallet2::long_poll_pool_state()
{
  // How long we sleep (and thus prevent retrying the connection) if we get an error
  const auto error_sleep = m_long_poll_local ? 500ms : 3s;
  // How long we wait for a long poll response before timing out; we add a 5s buffer to the usual
  // timeout to allow for network latency and beldexd response time.
  MINFO("long_poll_pool_state");


  using namespace cryptonote::rpc;

  GET_TRANSACTION_POOL_HASHES_BIN::request req  = {};
  req.long_poll        = true;
  req.tx_pool_checksum = get_long_poll_tx_pool_checksum();
  m_long_poll_client.set_timeout(cryptonote::rpc::GET_TRANSACTION_POOL_HASHES_BIN::long_poll_timeout + 5s);
  GET_TRANSACTION_POOL_HASHES_BIN::response res;
  try {
    res = m_long_poll_client.binary<GET_TRANSACTION_POOL_HASHES_BIN>(GET_TRANSACTION_POOL_HASHES_BIN::names()[0], req);
  } catch (const std::exception& e) {
    if (m_long_poll_disabled)
      MDEBUG("Long poll request cancelled");
    else
    {
      MWARNING("Long poll request failed: " << e.what());
      std::this_thread::sleep_for(error_sleep);
    }
    throw;
  }

  if (res.status == rpc::STATUS_TX_LONG_POLL_TIMED_OUT)
  {
    MINFO("Long poll replied with no pool change");
    return false;
  }

  THROW_WALLET_EXCEPTION_IF(res.status == rpc::STATUS_BUSY, error::daemon_busy, "get_transaction_pool_hashes.bin");
  THROW_WALLET_EXCEPTION_IF(res.status != rpc::STATUS_OK, error::get_tx_pool_error, res.status);

  crypto::hash checksum = crypto::null_hash;
  for (crypto::hash const &hash : res.tx_hashes)
    checksum ^= hash;
  {
    std::lock_guard lock{m_long_poll_tx_pool_checksum_mutex};
    m_long_poll_tx_pool_checksum = checksum;
  }

  return checksum != crypto::null_hash;
}

void wallet2::cancel_long_poll()
{
  m_long_poll_disabled = true;
  m_long_poll_client.cancel();
}

template <typename It, std::enable_if_t<std::is_same_v<crypto::hash, std::remove_const_t<typename It::value_type>>, int> = 0>
static std::vector<std::string> hashes_to_hex(It begin, It end)
{
  std::vector<std::string> hexes;
  if constexpr (std::is_base_of_v<std::random_access_iterator_tag, typename std::iterator_traits<It>::iterator_category>)
    hexes.reserve(std::distance(begin, end));
  while (begin != end)
    hexes.push_back(tools::type_to_hex(*begin++));
  return hexes;
}

//----------------------------------------------------------------------------------------------------
std::vector<wallet2::get_pool_state_tx> wallet2::get_pool_state(bool refreshed)
{
  std::vector<wallet2::get_pool_state_tx> process_txs;
  MTRACE("get_pool_state: take hashes from cache");
  std::vector<crypto::hash> flash_hashes, pool_hashes;
  {
    // We make two requests here: one for all pool txes, and then (assuming there are any) a second
    // one for flash txes.
    cryptonote::rpc::GET_TRANSACTION_POOL_HASHES_BIN::request req{};
    cryptonote::rpc::GET_TRANSACTION_POOL_HASHES_BIN::response res{};
    bool r = invoke_http<rpc::GET_TRANSACTION_POOL_HASHES_BIN>(req, res);
    THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_transaction_pool_hashes.bin");
    THROW_WALLET_EXCEPTION_IF(res.status == rpc::STATUS_BUSY, error::daemon_busy, "get_transaction_pool_hashes.bin");
    THROW_WALLET_EXCEPTION_IF(res.status != rpc::STATUS_OK, error::get_tx_pool_error);
    MTRACE("get_pool_state got full pool");
    pool_hashes = std::move(res.tx_hashes);

    // NOTE: Only request flashed transactions, normal transactions will appear
    // in the wallet when it arrives in a block. This is to prevent pulling down
    // TX's that are awaiting flash approval being cached in the wallet as
    // non-flash and external applications failing to respect this.
    req.flashed_txs_only = true;
    res = {};
    r = invoke_http<rpc::GET_TRANSACTION_POOL_HASHES_BIN>(req, res);
    THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_transaction_pool_hashes.bin");
    THROW_WALLET_EXCEPTION_IF(res.status == rpc::STATUS_BUSY, error::daemon_busy, "get_transaction_pool_hashes.bin");
    THROW_WALLET_EXCEPTION_IF(res.status != rpc::STATUS_OK, error::get_tx_pool_error);
    MTRACE("get_pool_state got flashes");
    flash_hashes = std::move(res.tx_hashes);
  }

  BELDEX_DEFER {
    if (m_encrypt_keys_after_refresh)
    {
      encrypt_keys(*m_encrypt_keys_after_refresh);
      m_encrypt_keys_after_refresh = std::nullopt;
    }
  };

  // remove any pending tx that's not in the pool
  std::unordered_map<crypto::hash, wallet2::unconfirmed_transfer_details>::iterator it = m_unconfirmed_txs.begin();
  while (it != m_unconfirmed_txs.end())
  {
    const crypto::hash &txid = it->first;
    bool found = std::find(pool_hashes.begin(), pool_hashes.end(), txid) != pool_hashes.end();
    auto pit = it++;
    if (!found)
    {
      // we want to avoid a false positive when we ask for the pool just after
      // a tx is removed from the pool due to being found in a new block, but
      // just before the block is visible by refresh. So we keep a boolean, so
      // that the first time we don't see the tx, we set that boolean, and only
      // delete it the second time it is checked (but only when refreshed, so
      // we're sure we've seen the blockchain state first)
      if (pit->second.m_state == wallet2::unconfirmed_transfer_details::pending)
      {
        LOG_PRINT_L1("Pending txid " << txid << " not in pool, marking as not in pool");
        pit->second.m_state = wallet2::unconfirmed_transfer_details::pending_not_in_pool;
      }
      else if (pit->second.m_state == wallet2::unconfirmed_transfer_details::pending_not_in_pool && refreshed)
      {
        LOG_PRINT_L1("Pending txid " << txid << " not in pool, marking as failed");
        pit->second.m_state = wallet2::unconfirmed_transfer_details::failed;

        // the inputs aren't spent anymore, since the tx failed
        for (size_t vini = 0; vini < pit->second.m_tx.vin.size(); ++vini)
        {
          // token inputs (txin_zy_input) must be released like native
          // ones, or a dropped token tx leaves them "spent" until a rescan.
          crypto::key_image k_image;
          if (const auto* in_native = std::get_if<txin_to_key>(&pit->second.m_tx.vin[vini]))
            k_image = in_native->k_image;
          else if (const auto* in_token = std::get_if<txin_zy_input>(&pit->second.m_tx.vin[vini]))
            k_image = in_token->k_image;
          else
            continue;
          for (size_t i = 0; i < m_transfers.size(); ++i)
          {
            const transfer_details &td = m_transfers[i];
            if (td.m_key_image == k_image)
            {
               LOG_PRINT_L1("Resetting spent status for output " << vini << ": " << td.m_key_image);
               set_unspent(i);
               break;
            }
          }
        }
      }
    }
  }
  MTRACE("get_pool_state done first loop");

  // remove pool txes to us that aren't in the pool anymore
  // but only if we just refreshed, so that the tx can go in
  // the in transfers list instead (or nowhere if it just
  // disappeared without being mined)
  if (refreshed)
    remove_obsolete_pool_txs(pool_hashes);

  MTRACE("get_pool_state done second loop");

  // gather txids of new flash txes to us. We just ignore non-flashes here (we pick them up when they
  // get mined into a block).
  std::vector<std::pair<crypto::hash, bool>> txids;
  for (const auto &txid: flash_hashes)
  {
    bool txid_found_in_up = false;
    for (const auto &up: m_unconfirmed_payments)
    {
      if (up.second.m_pd.m_tx_hash == txid)
      {
        txid_found_in_up = true;
        break;
      }
    }
    if (m_scanned_pool_txs[0].find(txid) != m_scanned_pool_txs[0].end() || m_scanned_pool_txs[1].find(txid) != m_scanned_pool_txs[1].end())
    {
      // if it's for us, we want to keep track of whether we saw a double spend, so don't bail out
      if (!txid_found_in_up)
      {
        LOG_PRINT_L2("Already seen " << txid << ", and not for us, skipped");
        continue;
      }
    }
    if (!txid_found_in_up)
    {
      LOG_PRINT_L1("Found new pool tx: " << txid);
      bool found = false;
      for (const auto &i: m_unconfirmed_txs)
      {
        if (i.first == txid)
        {
          found = true;
          // if this is a payment to yourself at a different subaddress account, don't skip it
          // so that you can see the incoming pool tx with 'show_transfers' on that receiving subaddress account
          const unconfirmed_transfer_details& utd = i.second;
          for (const auto& dst : utd.m_dests)
          {
            auto subaddr_index = m_subaddresses.find(dst.addr.m_spend_public_key);
            if (subaddr_index != m_subaddresses.end() && subaddr_index->second.major != utd.m_subaddr_account)
            {
              found = false;
              break;
            }
          }
          break;
        }
      }
      if (!found)
      {
        // not one of those we sent ourselves
        txids.push_back({txid, false});
      }
      else
      {
        LOG_PRINT_L1("We sent that one");
      }
    }
  }

  // get those txes
  if (!txids.empty())
  {
    nlohmann::json res;
    std::vector<std::string> hex_hashes;
    hex_hashes.reserve(txids.size());
    for (const auto &p: txids)
      hex_hashes.push_back(tools::type_to_hex(p.first));

    try {
      nlohmann::json get_transactions_params{
        {"txs_hashes", hex_hashes},
        {"prune",true},
        {"split",true},
        {"data",true}
      };
      res = m_http_client.json_rpc("get_transactions", get_transactions_params);
    } catch (const std::exception& e) {
      LOG_PRINT_L0("Failed to retrieve transactions: " << e.what());
      return process_txs;
    }
    for (const auto &tx_entry: res["txs"])
    {
      if (tx_entry["in_pool"].get<bool>())
      {
        cryptonote::transaction tx;
        cryptonote::blobdata bd;
        crypto::hash tx_hash;

        if (get_pruned_tx(tx_entry, tx, tx_hash))
        {
            auto i = std::find_if(txids.begin(), txids.end(),
                [tx_hash](const std::pair<crypto::hash, bool> &e) { return e.first == tx_hash; });
            if (i != txids.end())
            {
              process_txs.push_back({std::move(tx), tx_hash, tx_entry["double_spend_seen"].get<bool>(), tx_entry["flash"].get<bool>()});
            }
            else
            {
              MERROR("Got txid " << tx_hash << " which we did not ask for");
            }
        }
        else
        {
          LOG_PRINT_L0("Failed to parse transaction from daemon");
        }
      }
      else
      {
        LOG_PRINT_L1("Transaction from daemon was in pool, but is no more");
      }
    }
  }
  MTRACE("get_pool_state end");
  return process_txs;
}
//----------------------------------------------------------------------------------------------------
void wallet2::process_pool_state(const std::vector<get_pool_state_tx> &txs)
{
  const time_t now = time(NULL);
  for (const auto &e: txs)
  {
    process_new_transaction(e.tx_hash, e.tx, std::vector<uint64_t>(), 0, hf::none, now, false, true, e.flash, e.double_spend_seen, {});
    m_scanned_pool_txs[0].insert(e.tx_hash);
    if (m_scanned_pool_txs[0].size() > 5000)
    {
      std::swap(m_scanned_pool_txs[0], m_scanned_pool_txs[1]);
      m_scanned_pool_txs[0].clear();
    }
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::fast_refresh(uint64_t stop_height, uint64_t &blocks_start_height, std::list<crypto::hash> &short_chain_history, bool force)
{
  std::vector<crypto::hash> hashes;

  uint64_t checkpoint_height          = 0;
  crypto::hash checkpoint_hash        = cryptonote::get_newest_hardcoded_checkpoint(nettype(), &checkpoint_height);
  if ((stop_height > checkpoint_height && m_blockchain.size()-1 < checkpoint_height) && !force)
  {
    // we will drop all these, so don't bother getting them
    uint64_t missing_blocks = checkpoint_height - m_blockchain.size();
    while (missing_blocks-- > 0)
      m_blockchain.push_back(crypto::null_hash); // maybe a bit suboptimal, but deque won't do huge reallocs like vector
    m_blockchain.push_back(checkpoint_hash);
    m_blockchain.trim(checkpoint_height);
    m_cached_height = m_blockchain.size();
    short_chain_history.clear();
    get_short_chain_history(short_chain_history);
  }

  size_t current_index = m_blockchain.size();
  while(m_run.load(std::memory_order_relaxed) && current_index < stop_height)
  {
    pull_hashes(0, blocks_start_height, short_chain_history, hashes);
    if (hashes.size() <= 3)
      return;
    if (blocks_start_height < m_blockchain.offset())
    {
      MERROR("Blocks start before blockchain offset: " << blocks_start_height << " " << m_blockchain.offset());
      return;
    }
    current_index = blocks_start_height;
    if (hashes.size() + current_index < stop_height) {
      drop_from_short_history(short_chain_history, 3);
      std::vector<crypto::hash>::iterator right = hashes.end();
      // prepend 3 more
      for (int i = 0; i<3; i++) {
        right--;
        short_chain_history.push_front(*right);
      }
    }
    for(auto& bl_id: hashes)
    {
      if(current_index >= m_blockchain.size())
      {
        if (!(current_index % 1024))
          LOG_PRINT_L2( "Skipped block by height: " << current_index);
        m_blockchain.push_back(bl_id);
        m_cached_height++;

        if (0 != m_callback)
        { // FIXME: this isn't right, but simplewallet just logs that we got a block.
          cryptonote::block dummy;
          m_callback->on_new_block(current_index, dummy);
        }
      }
      else if(bl_id != m_blockchain[current_index])
      {
        //split detected here !!!
        return;
      }
      ++current_index;
      if (current_index >= stop_height)
        return;
    }
  }
}


bool wallet2::add_address_book_row(const cryptonote::account_public_address &address, const crypto::hash8 *payment_id, const std::string &description, bool is_subaddress)
{
  wallet2::address_book_row a;
  a.m_address = address;
  a.m_has_payment_id = !!payment_id;
  a.m_payment_id = payment_id ? *payment_id : crypto::null_hash8;
  a.m_description = description;
  a.m_is_subaddress = is_subaddress;

  auto old_size = m_address_book.size();
  m_address_book.push_back(a);
  if(m_address_book.size() == old_size+1)
    return true;
  return false;
}

bool wallet2::set_address_book_row(size_t row_id, const cryptonote::account_public_address &address, const crypto::hash8 *payment_id, const std::string &description, bool is_subaddress)
{
  wallet2::address_book_row a;
  a.m_address = address;
  a.m_has_payment_id = !!payment_id;
  a.m_payment_id = payment_id ? *payment_id : crypto::null_hash8;
  a.m_description = description;
  a.m_is_subaddress = is_subaddress;

  const auto size = m_address_book.size();
  if (row_id >= size)
    return false;
  m_address_book[row_id] = a;
  return true;
}

bool wallet2::delete_address_book_row(std::size_t row_id) {
  if(m_address_book.size() <= row_id)
    return false;

  m_address_book.erase(m_address_book.begin()+row_id);

  return true;
}

//----------------------------------------------------------------------------------------------------
std::shared_ptr<std::map<std::pair<uint64_t, uint64_t>, size_t>> wallet2::create_output_tracker_cache() const
{
  std::shared_ptr<std::map<std::pair<uint64_t, uint64_t>, size_t>> cache{new std::map<std::pair<uint64_t, uint64_t>, size_t>()};
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details &td = m_transfers[i];
    (*cache)[std::make_pair(td.is_rct() ? 0 : td.amount(), td.m_global_output_index)] = i;
  }
  return cache;
}

//----------------------------------------------------------------------------------------------------
void wallet2::refresh(bool trusted_daemon, uint64_t start_height, uint64_t & blocks_fetched, bool& received_money, bool check_pool)
{
  if (m_offline)
  {
    blocks_fetched = 0;
    received_money = 0;
    return;
  }

  if(m_light_wallet) {

    // MyMonero get_address_info needs to be called occasionally to trigger wallet sync.
    // This call is not really needed for other purposes and can be removed if mymonero changes their backend.
    light_rpc::GET_ADDRESS_INFO::response res{};

    // Get basic info
    if(light_wallet_get_address_info(res)) {
      // Last stored block height
      uint64_t prev_height = m_light_wallet_blockchain_height;
      // Update lw heights
      m_light_wallet_scanned_block_height = res.scanned_block_height;
      m_light_wallet_blockchain_height = res.blockchain_height;
      // If new height - call new_block callback
      if(m_light_wallet_blockchain_height != prev_height)
      {
        MDEBUG("new block since last time!");
        m_callback->on_lw_new_block(m_light_wallet_blockchain_height - 1);
      }
      m_light_wallet_connected = true;
      MDEBUG("lw scanned block height: " <<  m_light_wallet_scanned_block_height);
      MDEBUG("lw blockchain height: " <<  m_light_wallet_blockchain_height);
      MDEBUG(m_light_wallet_blockchain_height-m_light_wallet_scanned_block_height << " blocks behind");
      // TODO: add wallet created block info

      light_wallet_get_address_txs();
    } else
      m_light_wallet_connected = false;

    // Lighwallet refresh done
    return;
  }
  received_money = false;
  blocks_fetched = 0;
  uint64_t added_blocks = 0;
  size_t try_count = 0;
  crypto::hash last_tx_hash_id = m_transfers.size() ? m_transfers.back().m_txid : null_hash;
  std::list<crypto::hash> short_chain_history;
  tools::threadpool& tpool = tools::threadpool::getInstance();
  tools::threadpool::waiter waiter;
  uint64_t blocks_start_height;
  std::vector<cryptonote::block_complete_entry> blocks;
  std::vector<parsed_block> parsed_blocks;
  std::shared_ptr<std::map<std::pair<uint64_t, uint64_t>, size_t>> output_tracker_cache;
  hw::device &hwdev = m_account.get_device();

  // pull the first set of blocks
  get_short_chain_history(short_chain_history, (m_first_refresh_done || trusted_daemon) ? 1 : FIRST_REFRESH_GRANULARITY);
  m_run.store(true, std::memory_order_relaxed);
  if (start_height > m_blockchain.size() || m_refresh_from_block_height > m_blockchain.size()) {
    if (!start_height)
      start_height = m_refresh_from_block_height;
    // we can shortcut by only pulling hashes up to the start_height
    fast_refresh(start_height, blocks_start_height, short_chain_history);
    // regenerate the history now that we've got a full set of hashes
    short_chain_history.clear();
    get_short_chain_history(short_chain_history, (m_first_refresh_done || trusted_daemon) ? 1 : FIRST_REFRESH_GRANULARITY);
    start_height = 0;
    // and then fall through to regular refresh processing
  }

  // If stop() is called during fast refresh we don't need to continue
  if(!m_run.load(std::memory_order_relaxed))
    return;
  // always reset start_height to 0 to force short_chain_ history to be used on
  // subsequent pulls in this refresh.
  start_height = 0;

  BELDEX_DEFER {
    if (m_encrypt_keys_after_refresh)
    {
      encrypt_keys(*m_encrypt_keys_after_refresh);
      m_encrypt_keys_after_refresh = std::nullopt;
    }
    hwdev.computing_key_images(false);
  };


  // get updated pool state first, but do not process those txes just yet,
  // since that might cause a password prompt, which would introduce a data
  // leak allowing a passive adversary with traffic analysis capability to
  // infer when we get an incoming output
  std::vector<get_pool_state_tx> process_pool_txs;
  if (check_pool)
    process_pool_txs = get_pool_state(true /*refreshed*/);

  bool first = true, last = false;
  while(m_run.load(std::memory_order_relaxed))
  {
    uint64_t next_blocks_start_height;
    std::vector<cryptonote::block_complete_entry> next_blocks;
    std::vector<parsed_block> next_parsed_blocks;
    bool error;
    std::exception_ptr exception;
    try
    {
      // pull the next set of blocks while we're processing the current one
      error = false;
      next_blocks.clear();
      next_parsed_blocks.clear();
      added_blocks = 0;
      if (!first && blocks.empty())
        break;
      if (!last)
        tpool.submit(&waiter, [&]{pull_and_parse_next_blocks(start_height, next_blocks_start_height, short_chain_history, blocks, parsed_blocks, next_blocks, next_parsed_blocks, last, error, exception);});

      if (!first)
      {
        try
        {
          process_parsed_blocks(blocks_start_height, blocks, parsed_blocks, added_blocks, output_tracker_cache.get());
        }
        catch (const tools::error::out_of_hashchain_bounds_error&)
        {
          MINFO("Daemon claims next refresh block is out of hash chain bounds, resetting hash chain");
          uint64_t stop_height = m_blockchain.offset();
          std::vector<crypto::hash> tip(m_blockchain.size() - m_blockchain.offset());
          for (size_t i = m_blockchain.offset(); i < m_blockchain.size(); ++i)
            tip[i - m_blockchain.offset()] = m_blockchain[i];
          cryptonote::block b;
          generate_genesis(b);
          m_blockchain.clear();
          m_blockchain.push_back(get_block_hash(b));
          m_cached_height = m_blockchain.size();
          short_chain_history.clear();
          get_short_chain_history(short_chain_history);
          fast_refresh(stop_height, blocks_start_height, short_chain_history, true);
          THROW_WALLET_EXCEPTION_IF((m_blockchain.size() == stop_height || (m_blockchain.size() == 1 && stop_height == 0) ? false : true), error::wallet_internal_error, "Unexpected hashchain size");
          THROW_WALLET_EXCEPTION_IF(m_blockchain.offset() != 0, error::wallet_internal_error, "Unexpected hashchain offset");
          for (const auto &h: tip)
            m_blockchain.push_back(h);
          m_cached_height = m_blockchain.size();
          short_chain_history.clear();
          get_short_chain_history(short_chain_history);
          start_height = stop_height;
          throw std::runtime_error(""); // loop again
        }
        catch (const std::exception &e)
        {
          MERROR("Error parsing blocks: " << e.what());
          error = true;
        }
        blocks_fetched += added_blocks;
      }
      waiter.wait(&tpool);
      if(!first && blocks_start_height == next_blocks_start_height)
      {
        m_node_rpc_proxy.set_height(m_blockchain.size());
        break;
      }

      first = false;

      // handle error from async fetching thread
      if (error)
      {
        throw std::runtime_error("proxy exception in refresh thread");
      }

      // if we've got at least 10 blocks to refresh, assume we're starting
      // a long refresh, and setup a tracking output cache if we need to
      if (m_track_uses && (!output_tracker_cache || output_tracker_cache->empty()) && next_blocks.size() >= 10)
        output_tracker_cache = create_output_tracker_cache();

      // switch to the new blocks from the daemon
      blocks_start_height = next_blocks_start_height;
      blocks = std::move(next_blocks);
      parsed_blocks = std::move(next_parsed_blocks);
    }
    catch (const tools::error::password_needed&)
    {
      blocks_fetched += added_blocks;
      waiter.wait(&tpool);
      throw;
    }
    catch (const std::exception&)
    {
      blocks_fetched += added_blocks;
      waiter.wait(&tpool);
      if(try_count < 3)
      {
        LOG_PRINT_L1("Another try pull_blocks (try_count=" << try_count << ")...");
        first = true;
        start_height = 0;
        blocks.clear();
        parsed_blocks.clear();
        short_chain_history.clear();
        get_short_chain_history(short_chain_history, 1);
        ++try_count;
      }
      else
      {
        LOG_ERROR("pull_blocks failed, try_count=" << try_count);
        throw;
      }
    }
  }
  if(last_tx_hash_id != (m_transfers.size() ? m_transfers.back().m_txid : null_hash))
    received_money = true;

  uint64_t immutable_height = 0;
  if (m_node_rpc_proxy.get_immutable_height(immutable_height))
    m_immutable_height = immutable_height;

  try
  {
    // If stop() is called we don't need to check pending transactions
    if (check_pool && m_run.load(std::memory_order_relaxed) && !process_pool_txs.empty())
      process_pool_state(process_pool_txs);
  }
  catch (...)
  {
    LOG_PRINT_L1("Failed to check pending transactions");
  }

  m_first_refresh_done = true;
  if (m_background_syncing || m_is_background_wallet)
    m_background_sync_data.first_refresh_done = true;

  LOG_PRINT_L1("Refresh done, blocks received: " << blocks_fetched << ", balance (all accounts): " << print_money(balance_all(false)) << ", unlocked: " << print_money(unlocked_balance_all(false)));
}
//----------------------------------------------------------------------------------------------------
bool wallet2::refresh(bool trusted_daemon, uint64_t & blocks_fetched, bool& received_money, bool& ok)
{
  try
  {
    refresh(trusted_daemon, 0, blocks_fetched, received_money);
    ok = true;
  }
  catch (...)
  {
    ok = false;
  }
  return ok;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::get_rct_distribution(
    uint64_t &native_start_height, std::vector<uint64_t> &native_offsets, std::vector<uint64_t> &native_output_indices,
    uint64_t &token_start_height,  std::vector<uint64_t> &token_offsets,  std::vector<uint64_t> &token_output_indices)
{
  rpc::version_t rpc_version;
  if (!m_node_rpc_proxy.get_rpc_version(rpc_version))
    THROW_WALLET_EXCEPTION(tools::error::no_connection_to_daemon, "getversion");

  if (rpc_version < rpc::version_t{1, 19})
  {
    MWARNING("Daemon is too old, not requesting rct distribution");
    return false;
  }
  MDEBUG("Daemon is recent enough, requesting rct distribution");

  cryptonote::rpc::GET_OUTPUT_DISTRIBUTION_BIN::request req{};
  cryptonote::rpc::GET_OUTPUT_DISTRIBUTION_BIN::response res{};
  req.amounts.push_back(0);
  req.from_height = 0;
  req.cumulative = false;
  req.binary = true;
  req.compress = true;
  bool r = invoke_http<rpc::GET_OUTPUT_DISTRIBUTION_BIN>(req, res);
  if (!r)
  {
    MWARNING("Failed to request output distribution: no connection to daemon");
    return false;
  }
  if (res.status == rpc::STATUS_BUSY)
  {
    MWARNING("Failed to request output distribution: daemon is busy");
    return false;
  }
  if (res.status != rpc::STATUS_OK)
  {
    MWARNING("Failed to request output distribution: " << res.status);
    return false;
  }
  // Response carries one native (filter_type=1) and one token (filter_type=2) entry per amount.
  if (res.distributions.size() != 2)
  {
    MWARNING("Failed to request output distribution: expected 2 bucketed results, got " << res.distributions.size());
    return false;
  }

  const auto *native_d = static_cast<const cryptonote::rpc::GET_OUTPUT_DISTRIBUTION_BIN::distribution *>(nullptr);
  const auto *token_d  = static_cast<const cryptonote::rpc::GET_OUTPUT_DISTRIBUTION_BIN::distribution *>(nullptr);
  for (const auto &d : res.distributions)
  {
    if (d.filter_type == 1) native_d = &d;
    else if (d.filter_type == 2) token_d  = &d;
  }
  if (!native_d || !token_d)
  {
    MWARNING("Failed to request output distribution: missing native or token bucket");
    return false;
  }

  auto cumulate = [](std::vector<uint64_t> &v)
  {
    for (size_t i = 1; i < v.size(); ++i)
      v[i] += v[i - 1];
  };

  native_start_height  = native_d->data.start_height;
  native_offsets       = native_d->data.distribution;
  cumulate(native_offsets);
  native_output_indices = native_d->data.output_indices;

  token_start_height   = token_d->data.start_height;
  token_offsets        = token_d->data.distribution;
  cumulate(token_offsets);
  token_output_indices  = token_d->data.output_indices;

  LOG_PRINT_L1("Received rct distribution: native start_height=" << native_start_height
      << " size=" << native_offsets.size() << " indices=" << native_output_indices.size()
      << "; token start_height=" << token_start_height
      << " size=" << token_offsets.size() << " indices=" << token_output_indices.size());
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::get_output_blacklist(std::vector<uint64_t> &blacklist)
{
  cryptonote::rpc::GET_OUTPUT_BLACKLIST_BIN::response res{};
  bool r = invoke_http<rpc::GET_OUTPUT_BLACKLIST_BIN>({}, res);

  if (!r)
  {
    MWARNING("Failed to request output blacklist: no connection to daemon");
    return false;
  }
  blacklist = std::move(res.blacklist);
  return true;
}
//----------------------------------------------------------------------------------------------------
wallet2::detached_blockchain_data wallet2::detach_blockchain(uint64_t height, std::map<std::pair<uint64_t, uint64_t>, size_t> *output_tracker_cache)
{
  LOG_PRINT_L0("Detaching blockchain on height " << height);

  detached_blockchain_data dbd;
  if (m_background_syncing && height < m_background_sync_data.start_height)
    m_background_sync_data.start_height = height;

  size_t transfers_detached = 0;

  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    wallet2::transfer_details &td = m_transfers[i];
    if (td.m_spent && td.m_spent_height >= height)
    {
      LOG_PRINT_L1("Resetting spent/frozen status for output " << i << ": " << td.m_key_image);
      set_unspent(i);
      thaw(i);
    }
  }

  for (transfer_details &td: m_transfers)
  {
    while (!td.m_uses.empty() && td.m_uses.back().first >= height)
      td.m_uses.pop_back();
  }

  for (auto it = m_background_sync_data.txs.begin(); it != m_background_sync_data.txs.end(); )
  {
    if(height <= it->second.height)
      it = m_background_sync_data.txs.erase(it);
    else
      ++it;
  }

  if (output_tracker_cache)
    output_tracker_cache->clear();

  auto it = std::find_if(m_transfers.begin(), m_transfers.end(), [&](const transfer_details& td){return td.m_block_height >= height;});
  size_t i_start = it - m_transfers.begin();

  for(size_t i = i_start; i!= m_transfers.size();i++)
  {
    if (!m_transfers[i].m_key_image_known || m_transfers[i].m_key_image_partial)
      continue;
    auto it_ki = m_key_images.find(m_transfers[i].m_key_image);
    THROW_WALLET_EXCEPTION_IF(it_ki == m_key_images.end(), error::wallet_internal_error, "key image not found: index " + std::to_string(i) + ", ki " + tools::type_to_hex(m_transfers[i].m_key_image) + ", " + std::to_string(m_key_images.size()) + " key images known");
    m_key_images.erase(it_ki);
  }

  for(size_t i = i_start; i!= m_transfers.size();i++)
  {
    auto it_pk = m_pub_keys.find(m_transfers[i].get_public_key());
    THROW_WALLET_EXCEPTION_IF(it_pk == m_pub_keys.end(), error::wallet_internal_error, "public key not found");
    m_pub_keys.erase(it_pk);
  }

  transfers_detached = std::distance(it, m_transfers.end());
  dbd.detached_tx_hashes.reserve(transfers_detached);
  for (size_t i = i_start; i!=m_transfers.size();i++)
    dbd.detached_tx_hashes.insert(std::move(m_transfers[i].m_txid));
  MDEBUG(transfers_detached << " transfers detached / expected " << dbd.detached_tx_hashes.size());
  m_transfers.erase(it, m_transfers.end());

  uint64_t blocks_detached = 0;
  dbd.original_chain_size = m_blockchain.size();
  if (height >= m_blockchain.offset())
  {
    for (uint64_t i = height; i < m_blockchain.size(); ++i)
      dbd.detached_blockchain.push_back(m_blockchain[i]);
    blocks_detached = m_blockchain.size() - height;
    m_blockchain.crop(height);
    MDEBUG(blocks_detached << " blocks detached / expected " << dbd.detached_blockchain.size());
  }
  m_cached_height = m_blockchain.size();

  for (auto it = m_payments.begin(); it != m_payments.end(); )
  {
    if(height <= it->second.m_block_height)
    {
      dbd.detached_tx_hashes.insert(it->second.m_tx_hash);
      it = m_payments.erase(it);
    }
    else
      ++it;
  }

  for (auto it = m_confirmed_txs.begin(); it != m_confirmed_txs.end(); )
  {
    if(height <= it->second.m_block_height)
    {
      dbd.detached_tx_hashes.insert(it->first);
      dbd.detached_confirmed_txs_dests[it->first] = std::move(it->second.m_dests);
      it = m_confirmed_txs.erase(it);
    }
    else
      ++it;
  }

  LOG_PRINT_L0("Detached blockchain on height " << height << ", transfers detached " << transfers_detached << ", blocks detached " << blocks_detached);
  return dbd;
}
//----------------------------------------------------------------------------------------------------
void wallet2::handle_reorg(uint64_t height, std::map<std::pair<uint64_t, uint64_t>, size_t> *output_tracker_cache)
{
  // size  1 2 3 4 5 6 7 8 9
  // block 0 1 2 3 4 5 6 7 8
  //               C
  THROW_WALLET_EXCEPTION_IF(height < m_blockchain.offset() && m_blockchain.size() > m_blockchain.offset(),
      error::wallet_internal_error, "Daemon claims reorg below last checkpoint");

  detached_blockchain_data dbd = detach_blockchain(height, output_tracker_cache);

  if (m_callback)
    m_callback->on_reorg(height, dbd.detached_blockchain.size(), dbd.detached_tx_hashes.size());
}
//----------------------------------------------------------------------------------------------------
bool wallet2::deinit()
{
  m_is_initialized=false;
  unlock_keys_file();
  unlock_background_keys_file();
  m_account.deinit();
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::clear()
{
  m_blockchain.clear();
  m_cached_height = m_blockchain.size();
  m_transfers.clear();
  m_key_images.clear();
  m_pub_keys.clear();
  m_unconfirmed_txs.clear();
  m_payments.clear();
  m_tx_keys.clear();
  m_additional_tx_keys.clear();
  m_confirmed_txs.clear();
  m_unconfirmed_payments.clear();
  m_scanned_pool_txs[0].clear();
  m_scanned_pool_txs[1].clear();
  m_address_book.clear();
  m_subaddresses.clear();
  m_subaddress_labels.clear();
  m_multisig_rounds_passed = 0;
  m_device_last_key_image_sync = 0;
  m_background_sync_data = background_sync_data_t{};
  return true;
}
//----------------------------------------------------------------------------------------------------
void wallet2::clear_soft(bool keep_key_images)
{
  m_blockchain.clear();
  m_transfers.clear();
  if (!keep_key_images)
    m_key_images.clear();
  m_pub_keys.clear();
  m_unconfirmed_txs.clear();
  m_payments.clear();
  m_confirmed_txs.clear();
  m_unconfirmed_payments.clear();
  m_scanned_pool_txs[0].clear();
  m_scanned_pool_txs[1].clear();

  cryptonote::block b;
  generate_genesis(b);
  m_blockchain.push_back(get_block_hash(b));
  m_cached_height = m_blockchain.size();
  m_last_block_reward = cryptonote::get_outs_money_amount(b.miner_tx);
  m_background_sync_data = background_sync_data_t{};
}

//----------------------------------------------------------------------------------------------------
void wallet2::clear_user_data()
{
  for (auto i = m_confirmed_txs.begin(); i != m_confirmed_txs.end(); ++i)
    i->second.m_dests.clear();
  for (auto i = m_unconfirmed_txs.begin(); i != m_unconfirmed_txs.end(); ++i)
    i->second.m_dests.clear();
  for (auto i = m_transfers.begin(); i != m_transfers.end(); ++i)
    i->m_frozen = false;
  m_tx_keys.clear();
  m_additional_tx_keys.clear();
  m_tx_notes.clear();
  m_address_book.clear();
  m_subaddress_labels.clear();
  m_attributes.clear();
  m_account_tags = std::pair<std::map<std::string, std::string>, std::vector<std::string>>();
}
//----------------------------------------------------------------------------------------------------
/*!
 * \brief Stores wallet information to wallet file.
 * \param  keys_file_name Name of wallet file
 * \param  password       Password of wallet file
 * \param  watch_only     true to save only view key, false to save both spend and view keys
 * \return                Whether it was successful.
 */
bool wallet2::store_keys(const fs::path& keys_file_name, const epee::wipeable_string& password, bool watch_only)
{
  std::optional<wallet2::keys_file_data> keys_file_data = get_keys_file_data(password, watch_only);
  CHECK_AND_ASSERT_MES(keys_file_data, false, "failed to generate wallet keys data");

  return store_keys_file_data(keys_file_name, keys_file_data.value());
}
//----------------------------------------------------------------------------------------------------
bool wallet2::store_keys(const fs::path& keys_file_name, const crypto::chacha_key& key, bool watch_only, bool background_keys_file)
{
  std::optional<wallet2::keys_file_data> keys_file_data = get_keys_file_data(key, watch_only, background_keys_file);
  CHECK_AND_ASSERT_MES(keys_file_data != std::nullopt, false, "failed to generate wallet keys data");
  return store_keys_file_data(keys_file_name, keys_file_data.value(), background_keys_file);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::store_keys_file_data(const fs::path& keys_file_name, wallet2::keys_file_data &keys_file_data, bool background_keys_file)
{
  fs::path tmp_file_name = keys_file_name;
  tmp_file_name += ".new";
  std::string buf;
  bool r = false;
  try {
    buf = serialization::dump_binary(keys_file_data);
    r = tools::dump_file(tmp_file_name, buf);
  } catch (...) {}
  CHECK_AND_ASSERT_MES(r, false, "failed to generate wallet keys file " << tmp_file_name);

  if (!background_keys_file)
    unlock_keys_file();
  else
    unlock_background_keys_file();

  std::error_code e;
#ifdef WIN32
  // std::filesystem::rename is broken on Windows and fails if the file already exists
  fs::remove(keys_file_name, e);
#endif
  fs::rename(tmp_file_name, keys_file_name, e);
  if (background_keys_file)
    lock_background_keys_file(keys_file_name.string());
  else
    lock_keys_file();

  if (e) {
    fs::remove(tmp_file_name);
    LOG_ERROR("failed to update wallet keys file " << keys_file_name);
    return false;
  }

  return true;
}
//----------------------------------------------------------------------------------------------------
std::optional<wallet2::keys_file_data> wallet2::get_keys_file_data(const epee::wipeable_string& password, bool watch_only)
{
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, m_kdf_rounds);
  verify_password_with_cached_key(key);
  return get_keys_file_data(key, watch_only);
}
//----------------------------------------------------------------------------------------------------
std::optional<wallet2::keys_file_data> wallet2::get_keys_file_data(const crypto::chacha_key& key, bool watch_only, bool background_keys_file)
{
  std::string account_data;
  std::string multisig_signers;
  std::string multisig_derivations;
  cryptonote::account_base account = m_account;

  if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
  {
    account.encrypt_viewkey(key);
    account.decrypt_keys(key);
  }

  if (watch_only || background_keys_file)
    account.forget_spend_key();

  account.encrypt_keys(key);

  bool r = epee::serialization::store_t_to_binary(account, account_data);
  CHECK_AND_ASSERT_MES(r, std::nullopt, "failed to serialize wallet keys");
  std::optional<wallet2::keys_file_data> keys_file_data = (wallet2::keys_file_data) {};

  // Create a JSON object with "key_data" and "seed_language" as keys.
  rapidjson::Document json;
  json.SetObject();
  rapidjson::Value value(rapidjson::kStringType);
  value.SetString(account_data.c_str(), account_data.length());
  json.AddMember("key_data", value, json.GetAllocator());
  if (!seed_language.empty())
  {
    value.SetString(seed_language.c_str(), seed_language.length());
    json.AddMember("seed_language", value, json.GetAllocator());
  }

  rapidjson::Value value2(rapidjson::kNumberType);

  value2.SetInt(static_cast<int>(m_key_device_type));
  json.AddMember("key_on_device", value2, json.GetAllocator());

  value2.SetInt(watch_only ? 1 :0); // WTF ? JSON has different true and false types, and not boolean ??
  json.AddMember("watch_only", value2, json.GetAllocator());

  value2.SetInt(m_multisig ? 1 :0);
  json.AddMember("multisig", value2, json.GetAllocator());

  value2.SetUint(m_multisig_threshold);
  json.AddMember("multisig_threshold", value2, json.GetAllocator());

  if (m_multisig)
  {
    try {
      multisig_signers = serialization::dump_binary(m_multisig_signers);
    } catch (const std::exception& e) {
      LOG_ERROR("failed to serialize wallet multisig signers: " << e.what());
      return std::nullopt;
    }
    value.SetString(multisig_signers.c_str(), multisig_signers.length());
    json.AddMember("multisig_signers", value, json.GetAllocator());

    try {
      multisig_derivations = serialization::dump_binary(m_multisig_derivations);
    } catch (const std::exception& e) {
      LOG_ERROR("failed to serialize wallet multisig derivations");
      return std::nullopt;
    }
    value.SetString(multisig_derivations.c_str(), multisig_derivations.length());
    json.AddMember("multisig_derivations", value, json.GetAllocator());

    value2.SetUint(m_multisig_rounds_passed);
    json.AddMember("multisig_rounds_passed", value2, json.GetAllocator());
  }

  value2.SetInt(m_always_confirm_transfers ? 1 :0);
  json.AddMember("always_confirm_transfers", value2, json.GetAllocator());

  value2.SetInt(m_print_ring_members ? 1 :0);
  json.AddMember("print_ring_members", value2, json.GetAllocator());

  value2.SetInt(m_store_tx_info ? 1 :0);
  json.AddMember("store_tx_info", value2, json.GetAllocator());

  value2.SetUint(m_default_priority);
  json.AddMember("default_priority", value2, json.GetAllocator());

  value2.SetInt(m_auto_refresh ? 1 :0);
  json.AddMember("auto_refresh", value2, json.GetAllocator());

  value2.SetInt(m_refresh_type);
  json.AddMember("refresh_type", value2, json.GetAllocator());

  value2.SetUint64(m_refresh_from_block_height);
  json.AddMember("refresh_height", value2, json.GetAllocator());

  value2.SetInt(m_confirm_non_default_ring_size ? 1 :0);
  json.AddMember("confirm_non_default_ring_size", value2, json.GetAllocator());

  value2.SetInt(m_ask_password);
  json.AddMember("ask_password", value2, json.GetAllocator());

  value2.SetUint(m_min_output_count);
  json.AddMember("min_output_count", value2, json.GetAllocator());

  value2.SetUint64(m_min_output_value);
  json.AddMember("min_output_value", value2, json.GetAllocator());

  value2.SetInt(beldex::DISPLAY_DECIMAL_POINT);
  json.AddMember("default_decimal_point", value2, json.GetAllocator());

  value2.SetInt(m_merge_destinations ? 1 :0);
  json.AddMember("merge_destinations", value2, json.GetAllocator());

  value2.SetInt(m_confirm_backlog ? 1 :0);
  json.AddMember("confirm_backlog", value2, json.GetAllocator());

  value2.SetUint(m_confirm_backlog_threshold);
  json.AddMember("confirm_backlog_threshold", value2, json.GetAllocator());

  value2.SetInt(m_confirm_export_overwrite ? 1 :0);
  json.AddMember("confirm_export_overwrite", value2, json.GetAllocator());

  value2.SetUint(static_cast<std::underlying_type_t<network_type>>(m_nettype));
  json.AddMember("nettype", value2, json.GetAllocator());

  value2.SetInt(m_segregate_pre_fork_outputs ? 1 : 0);
  json.AddMember("segregate_pre_fork_outputs", value2, json.GetAllocator());

  value2.SetInt(m_key_reuse_mitigation2 ? 1 : 0);
  json.AddMember("key_reuse_mitigation2", value2, json.GetAllocator());

  value2.SetUint(m_segregation_height);
  json.AddMember("segregation_height", value2, json.GetAllocator());

  value2.SetUint64(m_ignore_outputs_above);
  json.AddMember("ignore_outputs_above", value2, json.GetAllocator());

  value2.SetUint64(m_ignore_outputs_below);
  json.AddMember("ignore_outputs_below", value2, json.GetAllocator());

  value2.SetInt(m_track_uses ? 1 : 0);
  json.AddMember("track_uses", value2, json.GetAllocator());

  value2.SetInt(m_background_sync_type);
  json.AddMember("background_sync_type", value2, json.GetAllocator());

  value2.SetInt(m_inactivity_lock_timeout.count());
  json.AddMember("inactivity_lock_timeout", value2, json.GetAllocator());

  value2.SetUint(m_subaddress_lookahead_major);
  json.AddMember("subaddress_lookahead_major", value2, json.GetAllocator());

  value2.SetUint(m_subaddress_lookahead_minor);
  json.AddMember("subaddress_lookahead_minor", value2, json.GetAllocator());

  value2.SetInt(m_original_keys_available ? 1 : 0);
  json.AddMember("original_keys_available", value2, json.GetAllocator());

  value2.SetUint(1);
  json.AddMember("encrypted_secret_keys", value2, json.GetAllocator());

  value.SetString(m_device_name.c_str(), m_device_name.size());
  json.AddMember("device_name", value, json.GetAllocator());

  value.SetString(m_device_derivation_path.c_str(), m_device_derivation_path.size());
  json.AddMember("device_derivation_path", value, json.GetAllocator());

  std::string original_address;
  std::string original_view_secret_key;
  if (m_original_keys_available)
  {
    original_address = get_account_address_as_str(m_nettype, false, m_original_address);
    value.SetString(original_address.c_str(), original_address.length());
    json.AddMember("original_address", value, json.GetAllocator());
    original_view_secret_key = tools::type_to_hex(m_original_view_secret_key);
    value.SetString(original_view_secret_key.c_str(), original_view_secret_key.length());
    json.AddMember("original_view_secret_key", value, json.GetAllocator());
  }

  if (m_background_sync_type == BackgroundSyncCustomPassword && !background_keys_file && m_custom_background_key)
  {
    value.SetString(reinterpret_cast<const char*>(m_custom_background_key.value().data()), m_custom_background_key.value().size());
    json.AddMember("custom_background_key", value, json.GetAllocator());
  }

  // Serialize the JSON object
  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  json.Accept(writer);
  account_data = buffer.GetString();

  // Encrypt the entire JSON object.
  std::string cipher;
  cipher.resize(account_data.size());
  keys_file_data->iv = crypto::rand<crypto::chacha_iv>();
  crypto::chacha20(account_data.data(), account_data.size(), key, keys_file_data->iv, &cipher[0]);
  keys_file_data->account_data = cipher;
  return keys_file_data;
}
//----------------------------------------------------------------------------------------------------
void wallet2::setup_keys(const epee::wipeable_string &password)
{
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, m_kdf_rounds);
  // re-encrypt, but keep viewkey unencrypted
  if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
  {
    m_account.encrypt_keys(key);
    m_account.decrypt_viewkey(key);
  }

  static_assert(HASH_SIZE == sizeof(crypto::chacha_key), "Mismatched sizes of hash and chacha key");
  epee::mlocked<tools::scrubbed_arr<char, HASH_SIZE+1>> cache_key_data;
  memcpy(cache_key_data.data(), &key, HASH_SIZE);
  cache_key_data[HASH_SIZE] = hashkey::WALLET_CACHE;
  cn_fast_hash(cache_key_data.data(), HASH_SIZE+1, (crypto::hash&)m_cache_key);
  get_ringdb_key();
}
//----------------------------------------------------------------------------------------------------
void validate_background_cache_password_usage(const tools::wallet2::BackgroundSyncType background_sync_type, const std::optional<epee::wipeable_string> &background_cache_password, const bool multisig, const bool watch_only, const bool key_on_device)
{
  THROW_WALLET_EXCEPTION_IF(multisig || watch_only || key_on_device, error::wallet_internal_error, multisig
      ? "Background sync not implemented for multisig wallets" : watch_only
      ? "Background sync not implemented for view only wallets"
      : "Background sync not implemented for HW wallets");

  switch (background_sync_type)
  {
    case tools::wallet2::BackgroundSyncOff:
    {
      THROW_WALLET_EXCEPTION(error::wallet_internal_error, "background sync is not enabled");
      break;
    }
    case tools::wallet2::BackgroundSyncReusePassword:
    {
      THROW_WALLET_EXCEPTION_IF(background_cache_password, error::wallet_internal_error,
          "unexpected custom background cache password");
      break;
    }
    case tools::wallet2::BackgroundSyncCustomPassword:
    {
      THROW_WALLET_EXCEPTION_IF(!background_cache_password, error::wallet_internal_error,
          "expected custom background cache password");
      break;
    }
    default: THROW_WALLET_EXCEPTION(error::wallet_internal_error, "unknown background sync type");
  }
}
//----------------------------------------------------------------------------------------------------
void get_custom_background_key(const epee::wipeable_string &password, crypto::chacha_key &custom_background_key, const uint64_t kdf_rounds)
{
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, kdf_rounds);
  custom_background_key = derive_cache_key(key, hashkey::BACKGROUND_KEYS_FILE);
}
//----------------------------------------------------------------------------------------------------
const crypto::chacha_key wallet2::get_cache_key()
{
  if (m_background_sync_type == BackgroundSyncCustomPassword && m_background_syncing)
  {
    THROW_WALLET_EXCEPTION_IF(!m_custom_background_key, error::wallet_internal_error, "Custom background key not set");
    // Domain separate keys used to encrypt background keys file and cache
    return derive_cache_key(m_custom_background_key.value(), hashkey::BACKGROUND_CACHE);
  }
  else
  {
    return m_cache_key;
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::verify_password_with_cached_key(const epee::wipeable_string &password)
{
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, m_kdf_rounds);
  verify_password_with_cached_key(key);
}
//----------------------------------------------------------------------------------------------------
void wallet2::verify_password_with_cached_key(const crypto::chacha_key &key)
{
  // We use m_cache_key as a deterministic test to see if given key corresponds to original password
  const crypto::chacha_key cache_key = derive_cache_key(key, hashkey::WALLET_CACHE);
  THROW_WALLET_EXCEPTION_IF(cache_key != m_cache_key, error::invalid_password);
}
//----------------------------------------------------------------------------------------------------
void wallet2::change_password(const fs::path& filename, const epee::wipeable_string& original_password, const epee::wipeable_string& new_password)
{
  THROW_WALLET_EXCEPTION_IF(m_background_syncing || m_is_background_wallet, error::wallet_internal_error,
      "cannot change password from background wallet");

  if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
    decrypt_keys(original_password);
  setup_keys(new_password);
  rewrite(filename, new_password);
  if (!filename.empty())
    store();
}
//----------------------------------------------------------------------------------------------------
/*!
 * \brief Load wallet information from wallet file.
 * \param keys_file_name Name of wallet file
 * \param password       Password of wallet file
 */
bool wallet2::load_keys(const fs::path& keys_file_name, const epee::wipeable_string& password)
{
  std::string keys_file_buf;
  bool r = tools::slurp_file(keys_file_name, keys_file_buf);
  THROW_WALLET_EXCEPTION_IF(!r, error::file_read_error, keys_file_name);

  // Load keys from buffer
  std::optional<crypto::chacha_key> keys_to_encrypt;
  r = wallet2::load_keys_buf(keys_file_buf, password, keys_to_encrypt);

  // Rewrite with encrypted keys if unencrypted, ignore errors
  if (r && keys_to_encrypt)
  {
    if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
      encrypt_keys(*keys_to_encrypt);
    bool saved_ret = store_keys(keys_file_name, password, m_watch_only);
    if (!saved_ret)
    {
      // just moan a bit, but not fatal
      MERROR("Error saving keys file with encrypted keys, not fatal");
    }
    if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
      decrypt_keys(*keys_to_encrypt);
    m_keys_file_locker.reset();
  }
  return r;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::load_keys_buf(const std::string& keys_buf, const epee::wipeable_string& password) {
  std::optional<crypto::chacha_key> keys_to_encrypt;
  return wallet2::load_keys_buf(keys_buf, password, keys_to_encrypt);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::load_keys_buf(const std::string& keys_buf, const epee::wipeable_string& password, std::optional<crypto::chacha_key>& keys_to_encrypt) {

  // Decrypt the contents
  rapidjson::Document json;
  wallet2::keys_file_data keys_file_data;
  bool encrypted_secret_keys = false;
  try {
    serialization::parse_binary(keys_buf, keys_file_data);
  } catch (const std::exception& e) {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "internal error: failed to deserialize keys buffer: "s + e.what());
  }
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, m_kdf_rounds);
  std::string account_data;
  account_data.resize(keys_file_data.account_data.size());
  crypto::chacha20(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);
  const bool try_v0_format = json.Parse(account_data.c_str()).HasParseError() || !json.IsObject();
  if (try_v0_format)
    crypto::chacha8(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);

  // Check if it's a background keys file if both of the above formats fail
  {
    m_is_background_wallet = false;
    m_background_syncing = false;
    cryptonote::account_base account_data_check;
    if (try_v0_format && !epee::serialization::load_t_from_binary(account_data_check, account_data))
    {
      get_custom_background_key(password, key, m_kdf_rounds);
      crypto::chacha20(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);
      m_is_background_wallet = !json.Parse(account_data.c_str()).HasParseError() && json.IsObject();
      m_background_syncing = m_is_background_wallet; // start a background wallet background syncing
    }
  }

  // The contents should be JSON if the wallet follows the new format.
  if (json.Parse(account_data.c_str()).HasParseError())
  {
    is_old_file_format = true;
    m_watch_only = false;
    m_multisig = false;
    m_multisig_threshold = 0;
    m_multisig_signers.clear();
    m_multisig_rounds_passed = 0;
    m_multisig_derivations.clear();
    m_always_confirm_transfers = false;
    m_print_ring_members = false;
    m_store_tx_info = true;
    m_default_priority = 0;
    m_auto_refresh = true;
    m_refresh_type = RefreshType::RefreshDefault;
    m_refresh_from_block_height = 0;
    m_confirm_non_default_ring_size = true;
    m_ask_password = AskPasswordToDecrypt;
    m_min_output_count = 0;
    m_min_output_value = 0;
    m_merge_destinations = false;
    m_confirm_backlog = true;
    m_confirm_backlog_threshold = 0;
    m_confirm_export_overwrite = true;
    m_segregate_pre_fork_outputs = true;
    m_key_reuse_mitigation2 = true;
    m_segregation_height = 0;
    m_ignore_outputs_above = beldex::MONEY_SUPPLY;
    m_ignore_outputs_below = 0;
    m_track_uses = false;
    m_background_sync_type = BackgroundSyncOff;
    m_inactivity_lock_timeout = DEFAULT_INACTIVITY_LOCK_TIMEOUT;
    m_subaddress_lookahead_major = SUBADDRESS_LOOKAHEAD_MAJOR;
    m_subaddress_lookahead_minor = SUBADDRESS_LOOKAHEAD_MINOR;
    m_original_keys_available = false;
    m_device_name = "";
    m_device_derivation_path = "";
    m_key_device_type = hw::device::type::SOFTWARE;
    encrypted_secret_keys = false;
    m_custom_background_key = std::nullopt;
  }
  else if(json.IsObject())
  {
    if (!json.HasMember("key_data"))
    {
      LOG_ERROR("Field key_data not found in JSON");
      return false;
    }
    if (!json["key_data"].IsString())
    {
      LOG_ERROR("Field key_data found in JSON, but not String");
      return false;
    }
    const char *field_key_data = json["key_data"].GetString();
    account_data = std::string(field_key_data, field_key_data + json["key_data"].GetStringLength());

    if (json.HasMember("key_on_device"))
    {
      GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, key_on_device, int, Int, false, hw::device::type::SOFTWARE);
      m_key_device_type = static_cast<hw::device::type>(field_key_on_device);
    }

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, seed_language, std::string, String, false, std::string());
    if (field_seed_language_found)
    {
      set_seed_language(field_seed_language);
    }
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, watch_only, int, Int, false, false);
    m_watch_only = field_watch_only;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, multisig, int, Int, false, false);
    m_multisig = field_multisig;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, multisig_threshold, unsigned int, Uint, m_multisig, 0);
    m_multisig_threshold = field_multisig_threshold;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, multisig_rounds_passed, unsigned int, Uint, false, 0);
    m_multisig_rounds_passed = field_multisig_rounds_passed;
    if (m_multisig)
    {
      if (!json.HasMember("multisig_signers"))
      {
        LOG_ERROR("Field multisig_signers not found in JSON");
        return false;
      }
      if (!json["multisig_signers"].IsString())
      {
        LOG_ERROR("Field multisig_signers found in JSON, but not String");
        return false;
      }
      const char *field_multisig_signers = json["multisig_signers"].GetString();
      std::string multisig_signers = std::string(field_multisig_signers, field_multisig_signers + json["multisig_signers"].GetStringLength());
      try {
        serialization::parse_binary(multisig_signers, m_multisig_signers);
      } catch (const std::exception& e) {
        LOG_ERROR("Field multisig_signers found in JSON, but failed to parse: " << e.what());
        return false;
      }

      //previous version of multisig does not have this field
      if (json.HasMember("multisig_derivations"))
      {
        if (!json["multisig_derivations"].IsString())
        {
          LOG_ERROR("Field multisig_derivations found in JSON, but not String");
          return false;
        }
        const char *field_multisig_derivations = json["multisig_derivations"].GetString();
        std::string multisig_derivations = std::string(field_multisig_derivations, field_multisig_derivations + json["multisig_derivations"].GetStringLength());
        try {
          serialization::parse_binary(multisig_derivations, m_multisig_derivations);
        } catch (const std::exception& e) {
          LOG_ERROR("Field multisig_derivations found in JSON, but failed to parse: " << e.what());
          return false;
        }
      }
    }
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, always_confirm_transfers, int, Int, false, true);
    m_always_confirm_transfers = field_always_confirm_transfers;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, print_ring_members, int, Int, false, true);
    m_print_ring_members = field_print_ring_members;
    if (json.HasMember("store_tx_info"))
    {
      GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, store_tx_info, int, Int, true, true);
      m_store_tx_info = field_store_tx_info;
    }
    else if (json.HasMember("store_tx_keys")) // backward compatibility
    {
      GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, store_tx_keys, int, Int, true, true);
      m_store_tx_info = field_store_tx_keys;
    }
    else
      m_store_tx_info = true;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, default_priority, unsigned int, Uint, false, 0);
    if (field_default_priority_found)
    {
      m_default_priority = field_default_priority;
    }
    else
    {
      GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, default_fee_multiplier, unsigned int, Uint, false, 0);
      if (field_default_fee_multiplier_found)
        m_default_priority = field_default_fee_multiplier;
      else
        m_default_priority = 0;
    }
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, auto_refresh, int, Int, false, true);
    m_auto_refresh = field_auto_refresh;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, refresh_type, int, Int, false, RefreshType::RefreshDefault);
    m_refresh_type = RefreshType::RefreshDefault;
    if (field_refresh_type_found)
    {
      if (field_refresh_type == RefreshFull || field_refresh_type == RefreshOptimizeCoinbase || field_refresh_type == RefreshNoCoinbase)
        m_refresh_type = (RefreshType)field_refresh_type;
      else
        LOG_PRINT_L0("Unknown refresh-type value (" << field_refresh_type << "), using default");
    }
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, refresh_height, uint64_t, Uint64, false, 0);
    m_refresh_from_block_height = field_refresh_height;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, confirm_non_default_ring_size, int, Int, false, true);
    m_confirm_non_default_ring_size = field_confirm_non_default_ring_size;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, ask_password, AskPasswordType, Int, false, AskPasswordToDecrypt);
    m_ask_password = field_ask_password;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, min_output_count, uint32_t, Uint, false, 0);
    m_min_output_count = field_min_output_count;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, min_output_value, uint64_t, Uint64, false, 0);
    m_min_output_value = field_min_output_value;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, merge_destinations, int, Int, false, false);
    m_merge_destinations = field_merge_destinations;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, confirm_backlog, int, Int, false, true);
    m_confirm_backlog = field_confirm_backlog;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, confirm_backlog_threshold, uint32_t, Uint, false, 0);
    m_confirm_backlog_threshold = field_confirm_backlog_threshold;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, confirm_export_overwrite, int, Int, false, true);
    m_confirm_export_overwrite = field_confirm_export_overwrite;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, nettype, uint8_t, Uint, false, static_cast<uint8_t>(m_nettype));
    // The network type given in the program argument is inconsistent with the network type saved in the wallet
    THROW_WALLET_EXCEPTION_IF(static_cast<uint8_t>(m_nettype) != field_nettype, error::wallet_internal_error,
    (boost::format("%s wallet cannot be opened as %s wallet")
    % (field_nettype == 0 ? "Mainnet" : field_nettype == 1 ? "Testnet" : "Devnet")
    % (m_nettype == network_type::MAINNET ? "mainnet" : m_nettype == network_type::TESTNET ? "testnet" : "devnet")).str());
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, segregate_pre_fork_outputs, int, Int, false, true);
    m_segregate_pre_fork_outputs = field_segregate_pre_fork_outputs;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, key_reuse_mitigation2, int, Int, false, true);
    m_key_reuse_mitigation2 = field_key_reuse_mitigation2;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, segregation_height, int, Uint, false, 0);
    m_segregation_height = field_segregation_height;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, ignore_outputs_above, uint64_t, Uint64, false, beldex::MONEY_SUPPLY);
    m_ignore_outputs_above = field_ignore_outputs_above;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, ignore_outputs_below, uint64_t, Uint64, false, 0);
    m_ignore_outputs_below = field_ignore_outputs_below;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, track_uses, int, Int, false, false);
    m_track_uses = field_track_uses;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, inactivity_lock_timeout, uint32_t, Uint, false,
            m_nettype == network_type::MAINNET ? std::chrono::seconds{DEFAULT_INACTIVITY_LOCK_TIMEOUT}.count() : 0);
    m_inactivity_lock_timeout = std::chrono::seconds{field_inactivity_lock_timeout};
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, subaddress_lookahead_major, uint32_t, Uint, false, SUBADDRESS_LOOKAHEAD_MAJOR);
    m_subaddress_lookahead_major = field_subaddress_lookahead_major;
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, subaddress_lookahead_minor, uint32_t, Uint, false, SUBADDRESS_LOOKAHEAD_MINOR);
    m_subaddress_lookahead_minor = field_subaddress_lookahead_minor;

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, encrypted_secret_keys, uint32_t, Uint, false, false);
    encrypted_secret_keys = field_encrypted_secret_keys;

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, device_name, std::string, String, false, std::string());
    if (m_device_name.empty())
    {
      if (field_device_name_found)
      {
        m_device_name = field_device_name;
      }
      else
      {
        m_device_name = m_key_device_type == hw::device::type::LEDGER ? "Ledger" : "default";
      }
    }

    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, device_derivation_path, std::string, String, false, std::string());
    m_device_derivation_path = field_device_derivation_path;

    if (json.HasMember("original_keys_available"))
    {
      GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, original_keys_available, int, Int, false, false);
      m_original_keys_available = field_original_keys_available;
      if (m_original_keys_available)
      {
        GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, original_address, std::string, String, true, std::string());
        address_parse_info info;
        bool ok = get_account_address_from_str(info, m_nettype, field_original_address);
        if (!ok)
        {
          LOG_ERROR("Failed to parse original_address from JSON");
          return false;
        }
        m_original_address = info.address;
        GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, original_view_secret_key, std::string, String, true, std::string());
        ok = tools::hex_to_type(field_original_view_secret_key, m_original_view_secret_key);
        if (!ok)
        {
          LOG_ERROR("Failed to parse original_view_secret_key from JSON");
          return false;
        }
      }
    }
    else
    {
      m_original_keys_available = false;
    }
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, background_sync_type, BackgroundSyncType, Int, false, BackgroundSyncOff);
    m_background_sync_type = field_background_sync_type;

    // Load encryption key used to encrypt background cache
    crypto::chacha_key custom_background_key;
    m_custom_background_key = std::nullopt;
    if (m_background_sync_type == BackgroundSyncCustomPassword && !m_is_background_wallet)
    {
      if (!json.HasMember("custom_background_key"))
      {
        LOG_ERROR("Field custom_background_key not found in JSON");
        return false;
      }
      else if (!json["custom_background_key"].IsString())
      {
        LOG_ERROR("Field custom_background_key found in JSON, but not String");
        return false;
      }
      else if (json["custom_background_key"].GetStringLength() != sizeof(crypto::chacha_key))
      {
        LOG_ERROR("Field custom_background_key found in JSON, but not correct length");
        return false;
      }
      const char *field_custom_background_key = json["custom_background_key"].GetString();
      memcpy(custom_background_key.data(), field_custom_background_key, sizeof(crypto::chacha_key));
      m_custom_background_key = std::optional<crypto::chacha_key>(custom_background_key);
      LOG_PRINT_L1("Loaded custom background key derived from custom password");
    }
    else if (json.HasMember("custom_background_key"))
    {
      LOG_ERROR("Unexpected field custom_background_key found in JSON");
    }
  }
  else
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "invalid password");
    return false;
  }

  bool r = epee::serialization::load_t_from_binary(m_account, account_data);
  THROW_WALLET_EXCEPTION_IF(!r, error::invalid_password);
  if (m_key_device_type == hw::device::type::LEDGER || m_key_device_type == hw::device::type::TREZOR) {
    LOG_PRINT_L0("Account on device. Initing device...");
    hw::device &hwdev = lookup_device(m_device_name);
    THROW_WALLET_EXCEPTION_IF(!hwdev.set_name(m_device_name), error::wallet_internal_error, "Could not set device name " + m_device_name);
    hwdev.set_network_type(m_nettype);
    hwdev.set_derivation_path(m_device_derivation_path);
    hwdev.set_callback(get_device_callback());
    THROW_WALLET_EXCEPTION_IF(!hwdev.init(), error::wallet_internal_error, "Could not initialize the device " + m_device_name);
    THROW_WALLET_EXCEPTION_IF(!hwdev.connect(), error::wallet_internal_error, "Could not connect to the device " + m_device_name);
    m_account.set_device(hwdev);

    account_public_address device_account_public_address;
    THROW_WALLET_EXCEPTION_IF(!hwdev.get_public_address(device_account_public_address), error::wallet_internal_error, "Cannot get a device address");
    THROW_WALLET_EXCEPTION_IF(device_account_public_address != m_account.get_keys().m_account_address, error::wallet_internal_error,
            "Device wallet does not match wallet address. "
            "Device address: " + cryptonote::get_account_address_as_str(m_nettype, false, device_account_public_address) +
            ", wallet address: " + m_account.get_public_address_str(m_nettype));
    LOG_PRINT_L0("Device initialized...");
  } else if (key_on_device()) {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "hardware device not supported");
  }

  if (r)
  {
    if (encrypted_secret_keys)
    {
      m_account.decrypt_keys(key);
    }
    else
    {
      keys_to_encrypt = key;
    }
  }

  const cryptonote::account_keys& keys = m_account.get_keys();
  hw::device &hwdev = m_account.get_device();
  r = r && hwdev.verify_keys(keys.m_view_secret_key,  keys.m_account_address.m_view_public_key);
  if (!m_watch_only && !m_multisig && hwdev.device_protocol() != hw::device::protocol::COLD && !m_is_background_wallet)
    r = r && hwdev.verify_keys(keys.m_spend_secret_key, keys.m_account_address.m_spend_public_key);
  THROW_WALLET_EXCEPTION_IF(!r, error::wallet_files_doesnt_correspond, m_keys_file, m_wallet_file);

  if (r)
  {
    if (!m_is_background_wallet)
      setup_keys(password);
    else
      m_custom_background_key = std::optional<crypto::chacha_key>(key);
  }

  return true;
}

/*!
 * \brief verify password for default wallet keys file.
 * \param password       Password to verify
 * \return               true if password is correct
 *
 * for verification only
 * should not mutate state, unlike load_keys()
 * can be used prior to rewriting wallet keys file, to ensure user has entered the correct password
 *
 */
bool wallet2::verify_password(const epee::wipeable_string& password, crypto::secret_key &spend_key_out)
{
  // this temporary unlocking is necessary for Windows (otherwise the file couldn't be loaded).
  unlock_keys_file();
  const bool no_spend_key = m_account.get_device().device_protocol() == hw::device::protocol::COLD || m_watch_only || m_multisig || m_is_background_wallet;
  bool r = verify_password(m_keys_file, password, no_spend_key, m_account.get_device(), m_kdf_rounds, spend_key_out);
  lock_keys_file();
  return r;
}

/*!
 * \brief verify password for specified wallet keys file.
 * \param keys_file_name  Keys file to verify password for
 * \param password        Password to verify
 * \param no_spend_key    If set = only verify view keys, otherwise also spend keys
 * \param hwdev           The hardware device to use
 * \return                true if password is correct
 *
 * for verification only
 * should not mutate state, unlike load_keys()
 * can be used prior to rewriting wallet keys file, to ensure user has entered the correct password
 *
 */
bool wallet2::verify_password(const fs::path& keys_file_name, const epee::wipeable_string& password, bool no_spend_key, hw::device &hwdev, uint64_t kdf_rounds, crypto::secret_key &spend_key_out)
{
  rapidjson::Document json;
  wallet2::keys_file_data keys_file_data;
  std::string buf;
  bool encrypted_secret_keys = false;
  bool r = tools::slurp_file(keys_file_name, buf);
  THROW_WALLET_EXCEPTION_IF(!r, error::file_read_error, keys_file_name);

  // Decrypt the contents
  try {
    serialization::parse_binary(buf, keys_file_data);
  } catch (const std::exception& e) {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "internal error: failed to deserialize \"" + keys_file_name.u8string() + "\": " + e.what());
  }
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, kdf_rounds);
  std::string account_data;
  account_data.resize(keys_file_data.account_data.size());
  crypto::chacha20(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);
  const bool try_v0_format = json.Parse(account_data.c_str()).HasParseError() || !json.IsObject();
  if (try_v0_format)
    crypto::chacha8(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);

  // Check if it's a background keys file if both of the above formats fail
  {
    cryptonote::account_base account_data_check;
    if (try_v0_format && !epee::serialization::load_t_from_binary(account_data_check, account_data))
    {
      get_custom_background_key(password, key, kdf_rounds);
      crypto::chacha20(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);
      const bool is_background_wallet = !json.Parse(account_data.c_str()).HasParseError() && json.IsObject();
      no_spend_key = no_spend_key || is_background_wallet;
    }
  }

  // The contents should be JSON if the wallet follows the new format.
  if (json.Parse(account_data.c_str()).HasParseError())
  {
    // old format before JSON wallet key file format
  }
  else
  {
    account_data = std::string(json["key_data"].GetString(), json["key_data"].GetString() +
      json["key_data"].GetStringLength());
    GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, encrypted_secret_keys, uint32_t, Uint, false, false);
    encrypted_secret_keys = field_encrypted_secret_keys;
  }

  cryptonote::account_base account_data_check;

  r = epee::serialization::load_t_from_binary(account_data_check, account_data);

  if (encrypted_secret_keys)
    account_data_check.decrypt_keys(key);

  const cryptonote::account_keys& keys = account_data_check.get_keys();
  r = r && hwdev.verify_keys(keys.m_view_secret_key, keys.m_account_address.m_view_public_key);

  if (!no_spend_key) {
    r = r && hwdev.verify_keys(keys.m_spend_secret_key, keys.m_account_address.m_spend_public_key);
    spend_key_out = r ? keys.m_spend_secret_key : crypto::null_skey;
  } else {
    spend_key_out = crypto::null_skey;
  }

  return r;

}

void wallet2::encrypt_keys(const crypto::chacha_key &key)
{
  std::lock_guard lock{m_decrypt_keys_mutex};
  if (--m_decrypt_keys_lockers) // another lock left ?
    return;
  m_account.encrypt_keys(key);
  m_account.decrypt_viewkey(key);
}

void wallet2::decrypt_keys(const crypto::chacha_key &key)
{
  std::lock_guard lock{m_decrypt_keys_mutex};
  if (m_decrypt_keys_lockers++) // already unlocked ?
    return;
  verify_password_with_cached_key(key);

  m_account.encrypt_viewkey(key);
  m_account.decrypt_keys(key);
}

void wallet2::encrypt_keys(const epee::wipeable_string &password)
{
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, m_kdf_rounds);
  encrypt_keys(key);
}

void wallet2::decrypt_keys(const epee::wipeable_string &password)
{
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, m_kdf_rounds);
  decrypt_keys(key);
}

void wallet2::setup_new_blockchain()
{
  cryptonote::block b;
  generate_genesis(b);
  m_blockchain.push_back(get_block_hash(b));
  m_cached_height = m_blockchain.size();
  m_last_block_reward = cryptonote::get_outs_money_amount(b.miner_tx);
  add_subaddress_account(tr("Primary account"));
}

void wallet2::create_keys_file(const fs::path &wallet_, bool watch_only, const epee::wipeable_string &password, bool create_address_file)
{
  if (!wallet_.empty())
  {
    bool r = store_keys(m_keys_file, password, watch_only);
    THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, m_keys_file);

    if (create_address_file)
    {
      auto addrfile = m_wallet_file;
      addrfile += ".address.txt";
      r = tools::dump_file(addrfile, m_account.get_public_address_str(m_nettype));
      if(!r) MERROR("String with address text not saved");
    }
  }
}


/*!
 * \brief determine the key storage for the specified wallet file
 * \param device_type     (OUT) wallet backend as enumerated in hw::device::type
 * \param keys_file_name  Keys file to verify password for
 * \param password        Password to verify
 * \return                true if password correct, else false
 *
 * for verification only - determines key storage hardware
 *
 */
bool wallet2::query_device(hw::device::type& device_type, const fs::path& keys_file_name, const epee::wipeable_string& password, uint64_t kdf_rounds)
{
  rapidjson::Document json;
  wallet2::keys_file_data keys_file_data;
  std::string buf;
  bool r = tools::slurp_file(keys_file_name, buf);
  THROW_WALLET_EXCEPTION_IF(!r, error::file_read_error, keys_file_name);

  // Decrypt the contents
  try {
    serialization::parse_binary(buf, keys_file_data);
  } catch (const std::exception& e) {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "internal error: failed to deserialize \"" + keys_file_name.u8string() + "\": " + e.what());
  }
  crypto::chacha_key key;
  crypto::generate_chacha_key(password.data(), password.size(), key, kdf_rounds);
  std::string account_data;
  account_data.resize(keys_file_data.account_data.size());
  crypto::chacha20(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);
  if (json.Parse(account_data.c_str()).HasParseError() || !json.IsObject())
    crypto::chacha8(keys_file_data.account_data.data(), keys_file_data.account_data.size(), key, keys_file_data.iv, &account_data[0]);

  device_type = hw::device::type::SOFTWARE;
  // The contents should be JSON if the wallet follows the new format.
  if (json.Parse(account_data.c_str()).HasParseError())
  {
    // old format before JSON wallet key file format
  }
  else
  {
    account_data = std::string(json["key_data"].GetString(), json["key_data"].GetString() +
      json["key_data"].GetStringLength());

    if (json.HasMember("key_on_device"))
    {
      GET_FIELD_FROM_JSON_RETURN_ON_ERROR(json, key_on_device, int, Int, false, hw::device::type::SOFTWARE);
      device_type = static_cast<hw::device::type>(field_key_on_device);
    }
  }

  cryptonote::account_base account_data_check;

  r = epee::serialization::load_t_from_binary(account_data_check, account_data);
  if (!r) return false;
  return true;
}

void wallet2::init_type(hw::device::type device_type)
{
  m_account_public_address = m_account.get_keys().m_account_address;
  m_watch_only = false;
  m_multisig = false;
  m_multisig_threshold = 0;
  m_multisig_signers.clear();
  m_original_keys_available = false;
  m_key_device_type = device_type;
}

/*!
 * \brief  Generates a wallet or restores one.
 * \param  wallet_              Name of wallet file
 * \param  password             Password of wallet file
 * \param  multisig_data        The multisig restore info and keys
 * \param  create_address_file  Whether to create an address file
 */
void wallet2::generate(const fs::path& wallet_, const epee::wipeable_string& password,
  const epee::wipeable_string& multisig_data, bool create_address_file)
{
  clear();
  prepare_file_names(wallet_);

  if (!wallet_.empty())
  {
    std::error_code ignored_ec;
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_wallet_file, ignored_ec), error::file_exists, m_wallet_file);
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_keys_file,   ignored_ec), error::file_exists, m_keys_file);
  }

  m_account.generate(rct::rct2sk(rct::zero()), true, false);

  THROW_WALLET_EXCEPTION_IF(multisig_data.size() < 32, error::invalid_multisig_seed);
  size_t offset = 0;
  uint32_t threshold = *(uint32_t*)(multisig_data.data() + offset);
  offset += sizeof(uint32_t);
  uint32_t total = *(uint32_t*)(multisig_data.data() + offset);
  offset += sizeof(uint32_t);
  THROW_WALLET_EXCEPTION_IF(threshold < 2, error::invalid_multisig_seed);
  THROW_WALLET_EXCEPTION_IF(total != threshold && total != threshold + 1, error::invalid_multisig_seed);
  const size_t n_multisig_keys =  total == threshold ? 1 : threshold;
  THROW_WALLET_EXCEPTION_IF(multisig_data.size() != 8 + 32 * (4 + n_multisig_keys + total), error::invalid_multisig_seed);

  std::vector<crypto::secret_key> multisig_keys;
  std::vector<crypto::public_key> multisig_signers;
  crypto::secret_key spend_secret_key = *(crypto::secret_key*)(multisig_data.data() + offset);
  offset += sizeof(crypto::secret_key);
  crypto::public_key spend_public_key = *(crypto::public_key*)(multisig_data.data() + offset);
  offset += sizeof(crypto::public_key);
  crypto::secret_key view_secret_key = *(crypto::secret_key*)(multisig_data.data() + offset);
  offset += sizeof(crypto::secret_key);
  crypto::public_key view_public_key = *(crypto::public_key*)(multisig_data.data() + offset);
  offset += sizeof(crypto::public_key);
  for (size_t n = 0; n < n_multisig_keys; ++n)
  {
    multisig_keys.push_back(*(crypto::secret_key*)(multisig_data.data() + offset));
    offset += sizeof(crypto::secret_key);
  }
  for (size_t n = 0; n < total; ++n)
  {
    multisig_signers.push_back(*(crypto::public_key*)(multisig_data.data() + offset));
    offset += sizeof(crypto::public_key);
  }

  crypto::public_key calculated_view_public_key;
  THROW_WALLET_EXCEPTION_IF(!crypto::secret_key_to_public_key(view_secret_key, calculated_view_public_key), error::invalid_multisig_seed);
  THROW_WALLET_EXCEPTION_IF(view_public_key != calculated_view_public_key, error::invalid_multisig_seed);
  crypto::public_key local_signer;
  THROW_WALLET_EXCEPTION_IF(!crypto::secret_key_to_public_key(spend_secret_key, local_signer), error::invalid_multisig_seed);
  THROW_WALLET_EXCEPTION_IF(std::find(multisig_signers.begin(), multisig_signers.end(), local_signer) == multisig_signers.end(), error::invalid_multisig_seed);
  rct::key skey = rct::zero();
  for (const auto &msk: multisig_keys)
    sc_add(skey.bytes, skey.bytes, rct::sk2rct(msk).bytes);
  THROW_WALLET_EXCEPTION_IF(!(rct::rct2sk(skey) == spend_secret_key), error::invalid_multisig_seed);
  memwipe(&skey, sizeof(rct::key));

  m_account.make_multisig(view_secret_key, spend_secret_key, spend_public_key, multisig_keys);
  m_account.finalize_multisig(spend_public_key);

  // Not possible to restore a multisig wallet that is able to activate the MMS
  // (because the original keys are not (yet) part of the restore info), so
  // keep m_original_keys_available to false
  init_type(hw::device::type::SOFTWARE);
  m_multisig = true;
  m_multisig_threshold = threshold;
  m_multisig_signers = multisig_signers;
  setup_keys(password);

  create_keys_file(wallet_, false, password, m_nettype != network_type::MAINNET || create_address_file);
  setup_new_blockchain();

  if (!wallet_.empty())
    store();
}

/*!
 * \brief  Generates a wallet or restores one.
 * \param  wallet_                 Name of wallet file
 * \param  password                Password of wallet file
 * \param  recovery_param          If it is a restore, the recovery key
 * \param  recover                 Whether it is a restore
 * \param  two_random              Whether it is a non-deterministic wallet
 * \param  create_address_file     Whether to create an address file
 * \return                         The secret key of the generated wallet
 */
crypto::secret_key wallet2::generate(const fs::path& wallet_, const epee::wipeable_string& password,
  const crypto::secret_key& recovery_param, bool recover, bool two_random, bool create_address_file)
{
  clear();
  prepare_file_names(wallet_);

  if (!wallet_.empty())
  {
    std::error_code ignored_ec;
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_wallet_file, ignored_ec), error::file_exists, m_wallet_file);
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_keys_file,   ignored_ec), error::file_exists, m_keys_file);
  }

  crypto::secret_key retval = m_account.generate(recovery_param, recover, two_random);

  init_type(hw::device::type::SOFTWARE);
  setup_keys(password);

  // calculate a starting refresh height
  if(m_refresh_from_block_height == 0 && !recover){
    m_refresh_from_block_height = estimate_blockchain_height();
  }

  create_keys_file(wallet_, false, password, m_nettype != network_type::MAINNET || create_address_file);

  setup_new_blockchain();

  if (!wallet_.empty())
    store();

  return retval;
}

 uint64_t wallet2::estimate_blockchain_height()
 {
   const uint64_t blocks_per_month = BLOCKS_PER_DAY * 30;

   // try asking the daemon first
   std::string err;
   uint64_t height = 0;

   // we get the max of approximated height and local height.
   // approximated height is the least of daemon target height
   // (the max of what the other daemons are claiming is their
   // height) and the theoretical height based on the local
   // clock. This will be wrong only if both the local clock
   // is bad *and* a peer daemon claims a highest height than
   // the real chain.
   // local height is the height the local daemon is currently
   // synced to, it will be lower than the real chain height if
   // the daemon is currently syncing.
   // If we use the approximate height we subtract one month as
   // a safety margin.
   height = get_approximate_blockchain_height();
   uint64_t target_height = get_daemon_blockchain_target_height(err);
   if (err.empty()) {
     if (target_height < height)
       height = target_height;
   } else {
     // if we couldn't talk to the daemon, check safety margin.
     if (height > blocks_per_month)
       height -= blocks_per_month;
     else
       height = 0;
   }
   uint64_t local_height = get_daemon_blockchain_height(err);
   if (err.empty() && local_height > height)
     height = local_height;
   return height;
 }

/*!
* \brief Creates a watch only wallet from a public address and a view secret key.
* \param  wallet_                 Name of wallet file
* \param  password                Password of wallet file
* \param  account_public_address  The account's public address
* \param  viewkey                 view secret key
* \param  create_address_file     Whether to create an address file
*/
void wallet2::generate(const fs::path& wallet_, const epee::wipeable_string& password,
  const cryptonote::account_public_address &account_public_address,
  const crypto::secret_key& viewkey, bool create_address_file)
{
  clear();
  prepare_file_names(wallet_);

  if (!wallet_.empty())
  {
    std::error_code ignored_ec;
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_wallet_file, ignored_ec), error::file_exists, m_wallet_file);
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_keys_file,   ignored_ec), error::file_exists, m_keys_file);
  }

  m_account.create_from_viewkey(account_public_address, viewkey);
  init_type(hw::device::type::SOFTWARE);
  m_watch_only = true;
  m_account_public_address = account_public_address;
  setup_keys(password);

  create_keys_file(wallet_, true, password, m_nettype != network_type::MAINNET || create_address_file);

  setup_new_blockchain();

  if (!wallet_.empty())
    store();
}

/*!
* \brief Creates a wallet from a public address and a spend/view secret key pair.
* \param  wallet_                 Name of wallet file
* \param  password                Password of wallet file
* \param  account_public_address  The account's public address
* \param  spendkey                spend secret key
* \param  viewkey                 view secret key
* \param  create_address_file     Whether to create an address file
*/
void wallet2::generate(const fs::path& wallet_, const epee::wipeable_string& password,
  const cryptonote::account_public_address &account_public_address,
  const crypto::secret_key& spendkey, const crypto::secret_key& viewkey, bool create_address_file)
{
  clear();
  prepare_file_names(wallet_);

  if (!wallet_.empty())
  {
    std::error_code ignored_ec;
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_wallet_file, ignored_ec), error::file_exists, m_wallet_file);
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_keys_file,   ignored_ec), error::file_exists, m_keys_file);
  }

  m_account.create_from_keys(account_public_address, spendkey, viewkey);
  init_type(hw::device::type::SOFTWARE);
  m_account_public_address = account_public_address;
  setup_keys(password);

  create_keys_file(wallet_, false, password, create_address_file);

  setup_new_blockchain();

  if (!wallet_.empty())
    store();
}

void wallet2::restore_from_device(const fs::path& wallet_, const epee::wipeable_string& password, const std::string &device_name,
    bool create_address_file, std::optional<std::string> hwdev_label, std::function<void(std::string msg)> progress_callback)
{
  clear();
  prepare_file_names(wallet_);

  std::error_code ignored_ec;
  if (!wallet_.empty()) {
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_wallet_file, ignored_ec), error::file_exists, m_wallet_file);
    THROW_WALLET_EXCEPTION_IF(fs::exists(m_keys_file,   ignored_ec), error::file_exists, m_keys_file);
  }

  auto &hwdev = lookup_device(device_name);
  hwdev.set_name(device_name);
  hwdev.set_network_type(m_nettype);
  hwdev.set_derivation_path(m_device_derivation_path);
  hwdev.set_callback(get_device_callback());

  m_account.create_from_device(hwdev);
  init_type(m_account.get_device().get_type());
  setup_keys(password);
  if (progress_callback)
    progress_callback(tr("Retrieved wallet address from device: ") + m_account.get_public_address_str(m_nettype));
  m_device_name = device_name;

  create_keys_file(wallet_, false, password, m_nettype != network_type::MAINNET || create_address_file);
  if (m_subaddress_lookahead_major == SUBADDRESS_LOOKAHEAD_MAJOR && m_subaddress_lookahead_minor == SUBADDRESS_LOOKAHEAD_MINOR)
  {
    // the default lookahead setting (50:200) is clearly too much for hardware wallet
    m_subaddress_lookahead_major = 5;
    m_subaddress_lookahead_minor = 20;
  }

  fs::path hwdev_filename = m_wallet_file;
  hwdev_filename += ".hwdev.txt";
  std::string hwdev_text = hwdev_label.value_or("");
  if (!tools::dump_file(hwdev_filename, hwdev_text))
    MERROR("failed to write .hwdev.txt comment file");

  if (progress_callback)
    progress_callback(tr("Setting up account and subaddresses"));
  setup_new_blockchain();
  if (!wallet_.empty()) {
    store();
  }
}

std::string wallet2::make_multisig(const epee::wipeable_string &password,
  const std::vector<crypto::secret_key> &view_keys,
  const std::vector<crypto::public_key> &spend_keys,
  uint32_t threshold)
{
  CHECK_AND_ASSERT_THROW_MES(!view_keys.empty(), "empty view keys");
  CHECK_AND_ASSERT_THROW_MES(view_keys.size() == spend_keys.size(), "Mismatched view/spend key sizes");
  CHECK_AND_ASSERT_THROW_MES(threshold > 1 && threshold <= spend_keys.size() + 1, "Invalid threshold");

  std::string extra_multisig_info;
  std::vector<crypto::secret_key> multisig_keys;
  rct::key spend_pkey = rct::identity();
  rct::key spend_skey;
  BELDEX_DEFER { memwipe(&spend_skey, sizeof(spend_skey)); };
  std::vector<crypto::public_key> multisig_signers;

  // decrypt keys
  bool reencrypt = false;
  crypto::chacha_key chacha_key;
  auto keys_reencryptor = beldex::defer([&] {
    if (reencrypt)
    {
      m_account.encrypt_keys(chacha_key);
      m_account.decrypt_viewkey(chacha_key);
    }
  });

  if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
  {
    crypto::generate_chacha_key(password.data(), password.size(), chacha_key, m_kdf_rounds);
    m_account.encrypt_viewkey(chacha_key);
    m_account.decrypt_keys(chacha_key);
    reencrypt = true;
  }

  // In common multisig scheme there are 4 types of key exchange rounds:
  // 1. First round is exchange of view secret keys and public spend keys.
  // 2. Middle round is exchange of derivations: Ki = b * Mj, where b - spend secret key,
  //    M - public multisig key (in first round it equals to public spend key), K - new public multisig key.
  // 3. Secret spend establishment round sets your secret multisig keys as follows: kl = H(Ml), where M - is *your* public multisig key,
  //    k - secret multisig key used to sign transactions. k and M are sets of keys, of course.
  //    And secret spend key as the sum of all participant's secret multisig keys
  // 4. Last round establishes multisig wallet's public spend key. Participants exchange their public multisig keys
  //    and calculate common spend public key as sum of all unique participants' public multisig keys.
  // Note that N/N scheme has only first round. N-1/N has 2 rounds: first and last. Common M/N has all 4 rounds.

  // IMPORTANT: wallet's public spend key is not equal to secret_spend_key * G!
  // Wallet's public spend key is the sum of unique public multisig keys of all participants.
  // secret_spend_key * G = public signer key

  if (threshold == spend_keys.size() + 1)
  {
    // In N / N case we only need to do one round and calculate secret multisig keys and new secret spend key
    MINFO("Creating spend key...");

    // Calculates all multisig keys and spend key
    cryptonote::generate_multisig_N_N(get_account().get_keys(), spend_keys, multisig_keys, spend_skey, spend_pkey);

    // Our signer key is b * G, where b is secret spend key.
    multisig_signers = spend_keys;
    multisig_signers.push_back(get_multisig_signer_public_key(get_account().get_keys().m_spend_secret_key));
  }
  else
  {
    // We just got public spend keys of all participants and deriving multisig keys (set of Mi = b * Bi).
    // note that derivations are public keys as DH exchange suppose it to be
    auto derivations = cryptonote::generate_multisig_derivations(get_account().get_keys(), spend_keys);

    spend_pkey = rct::identity();
    multisig_signers = std::vector<crypto::public_key>(spend_keys.size() + 1, crypto::null_pkey);

    if (threshold == spend_keys.size())
    {
      // N - 1 / N case

      // We need an extra step, so we package all the composite public keys
      // we know about, and make a signed string out of them
      MINFO("Creating spend key...");

      // Calculating set of our secret multisig keys as follows: mi = H(Mi),
      // where mi - secret multisig key, Mi - others' participants public multisig key
      multisig_keys = cryptonote::calculate_multisig_keys(derivations);

      // calculating current participant's spend secret key as sum of all secret multisig keys for current participant.
      // IMPORTANT: participant's secret spend key is not an entire wallet's secret spend!
      //            Entire wallet's secret spend is sum of all unique secret multisig keys
      //            among all of participants and is not held by anyone!
      spend_skey = rct::sk2rct(cryptonote::calculate_multisig_signer_key(multisig_keys));

      // Preparing data for the last round to calculate common public spend key. The data contains public multisig keys.
      extra_multisig_info = pack_multisignature_keys(secret_keys_to_public_keys(multisig_keys), rct::rct2sk(spend_skey));
    }
    else
    {
      // M / N case
      MINFO("Preparing keys for next exchange round...");

      // Preparing data for middle round - packing new public multisig keys to exchage with others.
      extra_multisig_info = pack_multisignature_keys(derivations, m_account.get_keys().m_spend_secret_key);
      spend_skey = rct::sk2rct(m_account.get_keys().m_spend_secret_key);

      // Need to store middle keys to be able to proceed in case of wallet shutdown.
      m_multisig_derivations = derivations;
    }
  }

  if (!m_original_keys_available)
  {
    // Save the original i.e. non-multisig keys so the MMS can continue to use them to encrypt and decrypt messages
    // (making a wallet multisig overwrites those keys, see account_base::make_multisig)
    m_original_address = m_account.get_keys().m_account_address;
    m_original_view_secret_key = m_account.get_keys().m_view_secret_key;
    m_original_keys_available = true;
  }

  clear();
  MINFO("Creating view key...");
  crypto::secret_key view_skey = cryptonote::generate_multisig_view_secret_key(get_account().get_keys().m_view_secret_key, view_keys);

  MINFO("Creating multisig address...");
  CHECK_AND_ASSERT_THROW_MES(m_account.make_multisig(view_skey, rct::rct2sk(spend_skey), rct::rct2pk(spend_pkey), multisig_keys),
      "Failed to create multisig wallet due to bad keys");
  memwipe(&spend_skey, sizeof(rct::key));

  init_type(hw::device::type::SOFTWARE);
  m_original_keys_available = true;
  m_multisig = true;
  m_multisig_threshold = threshold;
  m_multisig_signers = multisig_signers;
  ++m_multisig_rounds_passed;

  // re-encrypt keys
  keys_reencryptor.invoke();

  if (!m_wallet_file.empty())
  {
    fs::path addrfile = m_wallet_file;
    addrfile += ".address.txt";
    create_keys_file(m_wallet_file, false, password, fs::exists(addrfile));
  }

  setup_new_blockchain();

  if (!m_wallet_file.empty())
    store();

  return extra_multisig_info;
}

std::string wallet2::exchange_multisig_keys(const epee::wipeable_string &password,
  const std::vector<std::string> &info)
{
  THROW_WALLET_EXCEPTION_IF(info.empty(),
    error::wallet_internal_error, "Empty multisig info");

  if (!tools::starts_with(info[0], MULTISIG_EXTRA_INFO_MAGIC))
  {
    THROW_WALLET_EXCEPTION(
      error::wallet_internal_error, "Unsupported info string");
  }

  std::vector<crypto::public_key> signers;
  std::unordered_set<crypto::public_key> pkeys;

  THROW_WALLET_EXCEPTION_IF(!unpack_extra_multisig_info(info, signers, pkeys),
    error::wallet_internal_error, "Bad extra multisig info");

  return exchange_multisig_keys(password, pkeys, signers);
}

std::string wallet2::exchange_multisig_keys(const epee::wipeable_string &password,
  std::unordered_set<crypto::public_key> derivations,
  std::vector<crypto::public_key> signers)
{
  CHECK_AND_ASSERT_THROW_MES(!derivations.empty(), "empty pkeys");
  CHECK_AND_ASSERT_THROW_MES(!signers.empty(), "empty signers");

  bool ready = false;
  CHECK_AND_ASSERT_THROW_MES(multisig(&ready), "The wallet is not multisig");
  CHECK_AND_ASSERT_THROW_MES(!ready, "Multisig wallet creation process has already been finished");

  // keys are decrypted
  bool reencrypt = false;
  crypto::chacha_key chacha_key;
  BELDEX_DEFER {
    if (reencrypt)
    {
      m_account.encrypt_keys(chacha_key);
      m_account.decrypt_viewkey(chacha_key);
    }
  };
  if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
  {
    crypto::generate_chacha_key(password.data(), password.size(), chacha_key, m_kdf_rounds);
    m_account.encrypt_viewkey(chacha_key);
    m_account.decrypt_keys(chacha_key);
    reencrypt = true;
  }

  if (m_multisig_rounds_passed == multisig_rounds_required(m_multisig_signers.size(), m_multisig_threshold) - 1)
  {
    // the last round is passed and we have to calculate spend public key
    // add ours if not included
    crypto::public_key local_signer = get_multisig_signer_public_key();

    if (std::find(signers.begin(), signers.end(), local_signer) == signers.end())
    {
        signers.push_back(local_signer);
        for (const auto &msk: get_account().get_multisig_keys())
        {
            derivations.insert(rct::rct2pk(rct::scalarmultBase(rct::sk2rct(msk))));
        }
    }

    CHECK_AND_ASSERT_THROW_MES(signers.size() == m_multisig_signers.size(), "Bad signers size");

    // Summing all of unique public multisig keys to calculate common public spend key
    crypto::public_key spend_public_key = cryptonote::generate_multisig_M_N_spend_public_key(std::vector<crypto::public_key>(derivations.begin(), derivations.end()));
    m_account_public_address.m_spend_public_key = spend_public_key;
    m_account.finalize_multisig(spend_public_key);

    m_multisig_signers = signers;
    std::sort(m_multisig_signers.begin(), m_multisig_signers.end());

    ++m_multisig_rounds_passed;
    m_multisig_derivations.clear();

    if (!m_wallet_file.empty())
    {
      bool r = store_keys(m_keys_file, password, false);
      THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, m_keys_file);

      fs::path addrfile = m_wallet_file;
      addrfile += ".address.txt";
      if (fs::exists(addrfile))
      {
        r = tools::dump_file(addrfile, m_account.get_public_address_str(m_nettype));
        if(!r) MERROR("String with address text not saved");
      }
    }

    m_subaddresses.clear();
    m_subaddress_labels.clear();
    add_subaddress_account(tr("Primary account"));

    if (!m_wallet_file.empty())
      store();

    return {};
  }

  // Below are either middle or secret spend key establishment rounds

  for (const auto& key: m_multisig_derivations)
    derivations.erase(key);

  // Deriving multisig keys (set of Mi = b * Bi) according to DH from other participants' multisig keys.
  auto new_derivations = cryptonote::generate_multisig_derivations(get_account().get_keys(), std::vector<crypto::public_key>(derivations.begin(), derivations.end()));

  std::string extra_multisig_info;
  if (m_multisig_rounds_passed == multisig_rounds_required(m_multisig_signers.size(), m_multisig_threshold) - 2) // next round is last
  {
    // Next round is last therefore we are performing secret spend establishment round as described above.
    MINFO("Creating spend key...");

    // Calculating our secret multisig keys by hashing our public multisig keys.
    auto multisig_keys = cryptonote::calculate_multisig_keys(std::vector<crypto::public_key>(new_derivations.begin(), new_derivations.end()));
    // And summing it to get personal secret spend key
    crypto::secret_key spend_skey = cryptonote::calculate_multisig_signer_key(multisig_keys);

    m_account.make_multisig(m_account.get_keys().m_view_secret_key, spend_skey, rct::rct2pk(rct::identity()), multisig_keys);

    // Packing public multisig keys to exchange with others and calculate common public spend key in the last round
    extra_multisig_info = pack_multisignature_keys(secret_keys_to_public_keys(multisig_keys), spend_skey);
  }
  else
  {
    // This is just middle round
    MINFO("Preparing keys for next exchange round...");
    extra_multisig_info = pack_multisignature_keys(new_derivations, m_account.get_keys().m_spend_secret_key);
    m_multisig_derivations = new_derivations;
  }

  ++m_multisig_rounds_passed;

  if (!m_wallet_file.empty())
  {
    fs::path addrfile = m_wallet_file;
    addrfile += ".address.txt";
    create_keys_file(m_wallet_file, false, password, fs::exists(addrfile));
  }

  return extra_multisig_info;
}

void wallet2::unpack_multisig_info(const std::vector<std::string>& info,
  std::vector<crypto::public_key> &public_keys,
  std::vector<crypto::secret_key> &secret_keys) const
{
  // parse all multisig info
  public_keys.resize(info.size());
  secret_keys.resize(info.size());
  for (size_t i = 0; i < info.size(); ++i)
  {
    THROW_WALLET_EXCEPTION_IF(!verify_multisig_info(info[i], secret_keys[i], public_keys[i]),
        error::wallet_internal_error, "Bad multisig info: " + info[i]);
  }

  // remove duplicates
  for (size_t i = 0; i < secret_keys.size(); ++i)
  {
    for (size_t j = i + 1; j < secret_keys.size(); ++j)
    {
      if (rct::sk2rct(secret_keys[i]) == rct::sk2rct(secret_keys[j]))
      {
        MDEBUG("Duplicate key found, ignoring");
        secret_keys[j] = secret_keys.back();
        public_keys[j] = public_keys.back();
        secret_keys.pop_back();
        public_keys.pop_back();
        --j;
      }
    }
  }

  // people may include their own, weed it out
  const crypto::secret_key local_skey = cryptonote::get_multisig_blinded_secret_key(get_account().get_keys().m_view_secret_key);
  const crypto::public_key local_pkey = get_multisig_signer_public_key(get_account().get_keys().m_spend_secret_key);
  for (size_t i = 0; i < secret_keys.size(); ++i)
  {
    if (secret_keys[i] == local_skey)
    {
      MDEBUG("Local key is present, ignoring");
      secret_keys[i] = secret_keys.back();
      public_keys[i] = public_keys.back();
      secret_keys.pop_back();
      public_keys.pop_back();
      --i;
    }
    else
    {
      THROW_WALLET_EXCEPTION_IF(public_keys[i] == local_pkey, error::wallet_internal_error,
          "Found local spend public key, but not local view secret key - something very weird");
    }
  }
}

std::string wallet2::make_multisig(const epee::wipeable_string &password,
  const std::vector<std::string> &info,
  uint32_t threshold)
{
  std::vector<crypto::secret_key> secret_keys(info.size());
  std::vector<crypto::public_key> public_keys(info.size());
  unpack_multisig_info(info, public_keys, secret_keys);
  return make_multisig(password, secret_keys, public_keys, threshold);
}

bool wallet2::finalize_multisig(const epee::wipeable_string &password, const std::unordered_set<crypto::public_key> &pkeys, std::vector<crypto::public_key> signers)
{
  bool ready;
  uint32_t threshold, total;
  if (!multisig(&ready, &threshold, &total))
  {
    MERROR("This is not a multisig wallet");
    return false;
  }
  if (ready)
  {
    MERROR("This multisig wallet is already finalized");
    return false;
  }
  if (threshold + 1 != total)
  {
    MERROR("finalize_multisig should only be used for N-1/N wallets, use exchange_multisig_keys instead");
    return false;
  }
  exchange_multisig_keys(password, pkeys, signers);
  return true;
}

bool wallet2::unpack_extra_multisig_info(const std::vector<std::string>& info,
  std::vector<crypto::public_key> &signers,
  std::unordered_set<crypto::public_key> &pkeys) const
{
  // parse all multisig info
  signers.resize(info.size(), crypto::null_pkey);
  for (size_t i = 0; i < info.size(); ++i)
  {
      if (!verify_extra_multisig_info(info[i], pkeys, signers[i]))
      {
          return false;
      }
  }

  return true;
}

bool wallet2::finalize_multisig(const epee::wipeable_string &password, const std::vector<std::string> &info)
{
  std::unordered_set<crypto::public_key> public_keys;
  std::vector<crypto::public_key> signers;
  if (!unpack_extra_multisig_info(info, signers, public_keys))
  {
    MERROR("Bad multisig info");
    return false;
  }

  return finalize_multisig(password, public_keys, signers);
}

std::string wallet2::get_multisig_info() const
{
  // It's a signed package of private view key and public spend key
  const crypto::secret_key skey = cryptonote::get_multisig_blinded_secret_key(get_account().get_keys().m_view_secret_key);
  const crypto::public_key pkey = get_multisig_signer_public_key(get_account().get_keys().m_spend_secret_key);
  crypto::hash hash;

  std::string data;
  data += std::string((const char *)&skey, sizeof(crypto::secret_key));
  data += std::string((const char *)&pkey, sizeof(crypto::public_key));

  data.resize(data.size() + sizeof(crypto::signature));
  crypto::cn_fast_hash(data.data(), data.size() - sizeof(signature), hash);
  crypto::signature &signature = *(crypto::signature*)&data[data.size() - sizeof(crypto::signature)];
  crypto::generate_signature(hash, pkey, get_multisig_blinded_secret_key(get_account().get_keys().m_spend_secret_key), signature);

  return std::string{MULTISIG_MAGIC} + tools::base58::encode(data);
}

bool wallet2::verify_multisig_info(const std::string &data, crypto::secret_key &skey, crypto::public_key &pkey)
{
  if (!tools::starts_with(data, MULTISIG_MAGIC))
  {
    MERROR("Multisig info header check error");
    return false;
  }
  std::string decoded;
  if (!tools::base58::decode(data.substr(MULTISIG_MAGIC.size()), decoded))
  {
    MERROR("Multisig info decoding error");
    return false;
  }
  if (decoded.size() != sizeof(crypto::secret_key) + sizeof(crypto::public_key) + sizeof(crypto::signature))
  {
    MERROR("Multisig info is corrupt");
    return false;
  }

  size_t offset = 0;
  skey = *(const crypto::secret_key*)(decoded.data() + offset);
  offset += sizeof(skey);
  pkey = *(const crypto::public_key*)(decoded.data() + offset);
  offset += sizeof(pkey);
  const crypto::signature &signature = *(const crypto::signature*)(decoded.data() + offset);

  crypto::hash hash;
  crypto::cn_fast_hash(decoded.data(), decoded.size() - sizeof(signature), hash);
  if (!crypto::check_signature(hash, pkey, signature))
  {
    MERROR("Multisig info signature is invalid");
    return false;
  }

  return true;
}

bool wallet2::verify_extra_multisig_info(const std::string &data, std::unordered_set<crypto::public_key> &pkeys, crypto::public_key &signer)
{
  if (!tools::starts_with(data, MULTISIG_EXTRA_INFO_MAGIC))
  {
    MERROR("Multisig info header check error");
    return false;
  }
  std::string decoded;
  if (!tools::base58::decode(data.substr(MULTISIG_EXTRA_INFO_MAGIC.size()), decoded))
  {
    MERROR("Multisig info decoding error");
    return false;
  }
  if (decoded.size() < sizeof(crypto::public_key) + sizeof(crypto::signature))
  {
    MERROR("Multisig info is corrupt");
    return false;
  }
  if ((decoded.size() - (sizeof(crypto::public_key) + sizeof(crypto::signature))) % sizeof(crypto::public_key))
  {
    MERROR("Multisig info is corrupt");
    return false;
  }

  const size_t n_keys = (decoded.size() - (sizeof(crypto::public_key) + sizeof(crypto::signature))) / sizeof(crypto::public_key);
  size_t offset = 0;
  signer = *(const crypto::public_key*)(decoded.data() + offset);
  offset += sizeof(signer);
  const crypto::signature &signature = *(const crypto::signature*)(decoded.data() + offset + n_keys * sizeof(crypto::public_key));

  crypto::hash hash;
  crypto::cn_fast_hash(decoded.data(), decoded.size() - sizeof(signature), hash);
  if (!crypto::check_signature(hash, signer, signature))
  {
    MERROR("Multisig info signature is invalid");
    return false;
  }

  for (size_t n = 0; n < n_keys; ++n)
  {
    crypto::public_key mspk = *(const crypto::public_key*)(decoded.data() + offset);
    pkeys.insert(mspk);
    offset += sizeof(mspk);
  }

  return true;
}

bool wallet2::multisig(bool *ready, uint32_t *threshold, uint32_t *total) const
{
  if (!m_multisig)
    return false;
  if (threshold)
    *threshold = m_multisig_threshold;
  if (total)
    *total = m_multisig_signers.size();
  if (ready)
    *ready = !(get_account().get_keys().m_account_address.m_spend_public_key == rct::rct2pk(rct::identity()));
  return true;
}

bool wallet2::has_multisig_partial_key_images() const
{
  if (!m_multisig)
    return false;
  for (const auto &td: m_transfers)
    if (td.m_key_image_partial)
      return true;
  return false;
}

bool wallet2::has_unknown_key_images() const
{
  for (const auto &td: m_transfers)
    if (!td.m_key_image_known)
      return true;
  return false;
}

/*!
 * \brief Rewrites to the wallet file for wallet upgrade (doesn't generate key, assumes it's already there)
 * \param wallet_name Name of wallet file (should exist)
 * \param password    Password for wallet file
 */
void wallet2::rewrite(const fs::path& wallet_name, const epee::wipeable_string& password)
{
  if (wallet_name.empty())
    return;
  THROW_WALLET_EXCEPTION_IF(m_background_syncing || m_is_background_wallet, error::wallet_internal_error,
    "cannot change wallet settings from background wallet");
  prepare_file_names(wallet_name);
  std::error_code ignored_ec;
  THROW_WALLET_EXCEPTION_IF(!fs::exists(m_keys_file, ignored_ec), error::file_not_found, m_keys_file);
  bool r = store_keys(m_keys_file, password, m_watch_only);
  THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, m_keys_file);

  // Update the background keys file when we rewrite the main wallet keys file
  if (m_background_sync_type == BackgroundSyncCustomPassword && m_custom_background_key)
  {
    const std::string background_keys_filename = make_background_keys_file_name(wallet_name.string());
    if (!lock_background_keys_file(background_keys_filename))
    {
      LOG_ERROR("Background keys file " << background_keys_filename << " is opened by another wallet program and cannot be rewritten");
      return; // not fatal, background keys file will just have different wallet settings
    }
    store_background_keys(m_custom_background_key.value());
    store_background_cache(m_custom_background_key.value(), true/*do_reset_background_sync_data*/);
  }
  else if (m_background_sync_type == BackgroundSyncReusePassword)
  {
    reset_background_sync_data(m_background_sync_data);
  }
}
/*!
 * \brief Writes to a file named based on the normal wallet (doesn't generate key, assumes it's already there)
 * \param wallet_name       Base name of wallet file
 * \param password          Password for wallet file
 * \param new_keys_filename [OUT] Name of new keys file
 */
void wallet2::write_watch_only_wallet(const fs::path& wallet_name, const epee::wipeable_string& password, fs::path& new_keys_filename)
{
  prepare_file_names(wallet_name);
  std::error_code ec;
  new_keys_filename = m_wallet_file;
  new_keys_filename += "-watchonly.keys";
  THROW_WALLET_EXCEPTION_IF(fs::exists(new_keys_filename, ec), error::file_save_error, new_keys_filename);
  bool r = store_keys(new_keys_filename, password, true);
  THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, new_keys_filename);
}
//----------------------------------------------------------------------------------------------------
void wallet2::wallet_exists(const fs::path& file_path, bool& keys_file_exists, bool& wallet_file_exists)
{
  fs::path keys_file, wallet_file, mms_file;
  do_prepare_file_names(file_path, keys_file, wallet_file, mms_file);

  std::error_code ignore;
  keys_file_exists = fs::exists(keys_file, ignore);
  wallet_file_exists = fs::exists(wallet_file, ignore);
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::make_background_wallet_file_name(const std::string &wallet_file)
{
  return wallet_file + BACKGROUND_WALLET_SUFFIX;
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::make_background_keys_file_name(const std::string &wallet_file)
{
  return make_background_wallet_file_name(wallet_file) + ".keys";
}
//----------------------------------------------------------------------------------------------------
bool wallet2::parse_payment_id(std::string_view payment_id_str, crypto::hash& payment_id)
{
  if (tools::hex_to_type(payment_id_str, payment_id))
    return true;
  crypto::hash8 payment_id8;
  if (tools::hex_to_type(payment_id_str, payment_id8))
  {
    payment_id = crypto::null_hash;
    std::memcpy(payment_id.data, payment_id8.data, sizeof(payment_id8));
    return true;
  }
  return false;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::prepare_file_names(const fs::path& file_path)
{
  do_prepare_file_names(file_path, m_keys_file, m_wallet_file, m_mms_file);
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::check_connection(rpc::version_t *version, bool *ssl, bool throw_on_http_error)
{
  THROW_WALLET_EXCEPTION_IF(!m_is_initialized, error::wallet_not_initialized);
  if (version) *version = {};

  if (m_offline)
  {
    m_rpc_version = 0;
    if (version)
      *version = {};
    if (ssl)
      *ssl = false;
    return false;
  }

  // TODO: Add light wallet version check.
  if(m_light_wallet) {
      m_rpc_version = 0;
      if (version)
        *version = {};
      if (ssl)
        *ssl = m_light_wallet_connected; // light wallet is always SSL
      return m_light_wallet_connected;
  }

  if (ssl)
    *ssl = tools::starts_with(m_http_client.get_base_url(), "https://");

  if (!m_rpc_version)
  {
    try {
      auto res = m_http_client.json_rpc("get_version", {});
      if(res["status"].get<std::string_view>() != rpc::STATUS_OK) return false;
      m_rpc_version = res["version"].get<uint32_t>();
    } catch(...) {
      return false;
    }
  }
  if (version)
    *version = rpc::make_version(m_rpc_version);

  return true;
}
//----------------------------------------------------------------------------------------------------
void wallet2::set_offline(bool offline)
{
  m_offline = offline;
  m_node_rpc_proxy.set_offline(offline);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::generate_chacha_key_from_secret_keys(crypto::chacha_key &key) const
{
  hw::device &hwdev =  m_account.get_device();
  return hwdev.generate_chacha_key(m_account.get_keys(), key, m_kdf_rounds);
}
//----------------------------------------------------------------------------------------------------
void wallet2::generate_chacha_key_from_password(const epee::wipeable_string &pass, crypto::chacha_key &key) const
{
  crypto::generate_chacha_key(pass.data(), pass.size(), key, m_kdf_rounds);
}
//----------------------------------------------------------------------------------------------------
void wallet2::load(const fs::path& wallet_, const epee::wipeable_string& password, const std::string& keys_buf, const std::string& cache_buf)
{
  clear();
  prepare_file_names(wallet_);

  // determine if loading from file system or string buffer
  bool use_fs = !wallet_.empty();
  THROW_WALLET_EXCEPTION_IF((use_fs && !keys_buf.empty()) || (!use_fs && keys_buf.empty()), error::file_read_error, "must load keys either from file system or from buffer");\

  std::error_code e;
  if (use_fs)
  {
    bool exists = fs::exists(m_keys_file, e);
    THROW_WALLET_EXCEPTION_IF(e || !exists, error::file_not_found, m_keys_file);
    lock_keys_file();
    THROW_WALLET_EXCEPTION_IF(!is_keys_file_locked(), error::wallet_internal_error, "internal error: \"" + m_keys_file.u8string() + "\" is opened by another wallet program");

    // this temporary unlocking is necessary for Windows (otherwise the file couldn't be loaded).
    unlock_keys_file();
    if (!load_keys(m_keys_file, password))
    {
      THROW_WALLET_EXCEPTION_IF(true, error::file_read_error, m_keys_file);
    }
    LOG_PRINT_L0("Loaded wallet keys file, with public address: " << m_account.get_public_address_str(m_nettype));
    lock_keys_file();
  }
  else if (!load_keys_buf(keys_buf, password))
  {
    THROW_WALLET_EXCEPTION_IF(true, error::file_read_error, "failed to load keys from buffer");
  }

  wallet_keys_unlocker unlocker(*this, m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only && !m_is_background_wallet, password);

  //keys loaded ok!
  //try to load wallet file. but even if we failed, it is not big problem
  load_wallet_cache(use_fs, cache_buf);

  // Wallets used to wipe, but not erase, old unused multisig key info, which lead to huge memory leaks.
  // Here we erase these multisig keys if they're zero'd out to free up space.
  for (auto &td : m_transfers)
  {
    auto mk_it = td.m_multisig_k.begin();
    while (mk_it != td.m_multisig_k.end())
    {
      if (*mk_it == rct::zero())
        mk_it = td.m_multisig_k.erase(mk_it);
      else
        ++mk_it;
    }
  }

  cryptonote::block genesis;
  generate_genesis(genesis);
  crypto::hash genesis_hash = get_block_hash(genesis);

  if (m_blockchain.empty())
  {
    m_blockchain.push_back(genesis_hash);
    m_last_block_reward = cryptonote::get_outs_money_amount(genesis.miner_tx);
  }
  else
  {
    check_genesis(genesis_hash);
  }

  trim_hashchain();

  if (get_num_subaddress_accounts() == 0)
    add_subaddress_account(tr("Primary account"));

  try
  {
    find_and_save_rings(false);
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to save rings, will try again next time");
  }

  try
  {
    if (use_fs)
      m_message_store.read_from_file(get_multisig_wallet_state(), m_mms_file);
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to initialize MMS, it will be unusable");
  }

  try
  {
    if (use_fs)
      process_background_cache_on_open();
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to process background cache on open: " << e.what());
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::load_wallet_cache(const bool use_fs, const std::string& cache_buf)
{
  std::error_code e;
  if (use_fs && (!fs::exists(m_wallet_file, e) || e))
  {
    LOG_PRINT_L0("file not found: " << m_wallet_file << ", starting with empty blockchain");
    m_account_public_address = m_account.get_keys().m_account_address;
  }
  else if (use_fs || !cache_buf.empty())
  {
    wallet2::cache_file_data cache_file_data;
    std::string cache_file_buf;
    bool r = true;
    if (use_fs)
    {
      tools::slurp_file(m_wallet_file, cache_file_buf);
      THROW_WALLET_EXCEPTION_IF(!r, error::file_read_error, m_wallet_file);
    }

    // try to read it as an encrypted cache
    try
    {
      LOG_PRINT_L1("Trying to decrypt cache data");

      try {
        serialization::parse_binary(use_fs ? cache_file_buf : cache_buf, cache_file_data);
      } catch (const std::exception& e) {
        THROW_WALLET_EXCEPTION(error::wallet_internal_error, "internal error: failed to deserialize \"" + m_wallet_file.u8string() + "\": " + e.what());
      }
      std::string cache_data;
      cache_data.resize(cache_file_data.cache_data.size());
      crypto::chacha20(cache_file_data.cache_data.data(), cache_file_data.cache_data.size(), get_cache_key(), cache_file_data.iv, &cache_data[0]);

      try {
        std::stringstream iss;
        iss << cache_data;
        boost::archive::portable_binary_iarchive ar(iss);
        ar >> *this;
      }
      catch(...)
      {
        // try with previous scheme: direct from keys
        crypto::chacha_key key;
        generate_chacha_key_from_secret_keys(key);
        crypto::chacha20(cache_file_data.cache_data.data(), cache_file_data.cache_data.size(), key, cache_file_data.iv, &cache_data[0]);
        try {
          std::stringstream iss;
          iss << cache_data;
          boost::archive::portable_binary_iarchive ar(iss);
          ar >> *this;
        }
        catch (...)
        {
          crypto::chacha8(cache_file_data.cache_data.data(), cache_file_data.cache_data.size(), key, cache_file_data.iv, &cache_data[0]);
          try
          {
            std::stringstream iss;
            iss << cache_data;
            boost::archive::portable_binary_iarchive ar(iss);
            ar >> *this;
          }
          catch (...)
          {
            LOG_PRINT_L0("Failed to open portable binary, trying unportable");
            auto unportable = m_wallet_file;
            unportable += ".unportable";
            if (use_fs) fs::copy_file(m_wallet_file, unportable, fs::copy_options::overwrite_existing);
            std::stringstream iss;
            iss << cache_data;
            boost::archive::binary_iarchive ar(iss);
            ar >> *this;
          }
        }
      }
    }
    catch (...)
    {
      LOG_PRINT_L1("Failed to load encrypted cache, trying unencrypted");
      try {
        std::stringstream iss;
        iss << cache_file_buf;
        boost::archive::portable_binary_iarchive ar(iss);
        ar >> *this;
      }
      catch (...)
      {
        LOG_PRINT_L0("Failed to open portable binary, trying unportable");
        auto unportable = m_wallet_file;
        unportable += ".unportable";
        if (use_fs) fs::copy_file(m_wallet_file, unportable, fs::copy_options::overwrite_existing);
        std::stringstream iss;
        iss << cache_file_buf;
        boost::archive::binary_iarchive ar(iss);
        ar >> *this;
      }
    }
    THROW_WALLET_EXCEPTION_IF(
      m_account_public_address.m_spend_public_key != m_account.get_keys().m_account_address.m_spend_public_key ||
      m_account_public_address.m_view_public_key  != m_account.get_keys().m_account_address.m_view_public_key,
      error::wallet_files_doesnt_correspond, m_keys_file, m_wallet_file);
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::process_background_cache_on_open()
{
  if (m_wallet_file.empty())
    return;
  if (m_background_syncing || m_is_background_wallet)
    return;
  if (m_background_sync_type == BackgroundSyncOff)
    return;

  if (m_background_sync_type == BackgroundSyncReusePassword)
  {
    const background_sync_data_t background_sync_data = m_background_sync_data;
    const hashchain blockchain = m_blockchain;
    process_background_cache(background_sync_data, blockchain, m_last_block_reward);

    // Reset the background cache after processing
    reset_background_sync_data(m_background_sync_data);
  }
  else if (m_background_sync_type == BackgroundSyncCustomPassword)
  {
    // If the background wallet files don't exist, recreate them
    const std::string background_keys_file = make_background_keys_file_name(m_wallet_file.string());
    const std::string background_wallet_file = make_background_wallet_file_name(m_wallet_file.string());
    const bool background_keys_file_exists = fs::exists(background_keys_file);
    const bool background_wallet_exists = fs::exists(background_wallet_file);

    THROW_WALLET_EXCEPTION_IF(!lock_background_keys_file(background_keys_file), error::background_wallet_already_open, background_wallet_file);
    THROW_WALLET_EXCEPTION_IF(!m_custom_background_key, error::wallet_internal_error, "Custom background key not set");

    if (!background_keys_file_exists)
    {
      MDEBUG("Background keys file not found, restoring");
      store_background_keys(m_custom_background_key.value());
    }

    if (!background_wallet_exists)
    {
      MDEBUG("Background cache not found, restoring");
      store_background_cache(m_custom_background_key.value(), true/*do_reset_background_sync_data*/);
      return;
    }

    MDEBUG("Loading background cache");

    // Set up a minimal background wallet2 instance
    std::unique_ptr<wallet2> background_w2(new wallet2(m_nettype));
    background_w2->m_is_background_wallet = true;
    background_w2->m_background_syncing = true;
    background_w2->m_background_sync_type = m_background_sync_type;
    background_w2->m_custom_background_key = m_custom_background_key;

    cryptonote::account_base account = m_account;
    account.forget_spend_key();
    background_w2->m_account = account;

    // Load background cache from file
    background_w2->clear();
    background_w2->prepare_file_names(background_wallet_file);
    background_w2->load_wallet_cache(true/*use_fs*/);

    process_background_cache(background_w2->m_background_sync_data, background_w2->m_blockchain, background_w2->m_last_block_reward);

    // Reset the background cache after processing
    store_background_cache(m_custom_background_key.value(), true/*do_reset_background_sync_data*/);
  }
  else
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "unknown background sync type");
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::trim_hashchain()
{
  uint64_t height = 0;
  cryptonote::get_newest_hardcoded_checkpoint(nettype(), &height);

  for (const transfer_details &td: m_transfers)
    if (td.m_block_height < height)
      height = td.m_block_height;

  if (!m_blockchain.empty() && m_blockchain.size() == m_blockchain.offset())
  {
    MINFO("Fixing empty hashchain");
    nlohmann::json req_params{
      {"height", m_blockchain.size() - 1}
    };
    try {
      auto res = m_http_client.json_rpc("get_block_header_by_height", req_params);
      if (res["status"].get<std::string_view>() == rpc::STATUS_OK)
      {
        crypto::hash hash;
        tools::hex_to_type(res["block_header"]["hash"].get<std::string_view>(), hash);
        m_blockchain.refill(hash);
      }
      else
      {
        MERROR("Failed to request block header from daemon, hash chain may be unable to sync till the wallet is loaded with a usable daemon");
      }
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to request block header from daemon when requesting get_block_header_by_height, hash chain may be unable to sync till the wallet is loaded with a usable daemon");
    }
  }

  if (height > 0 && m_blockchain.size() > height)
  {
    --height;
    MDEBUG("trimming to " << height << ", offset " << m_blockchain.offset());
    m_blockchain.trim(height);
  }
  m_cached_height = m_blockchain.size();
}
//----------------------------------------------------------------------------------------------------
void wallet2::check_genesis(const crypto::hash& genesis_hash) const {
  std::string what("Genesis block mismatch. (Perhaps you forgot to use --testnet or --stagenet for a testnet/stagenet wallet?)");

  THROW_WALLET_EXCEPTION_IF(genesis_hash != m_blockchain.genesis(), error::wallet_internal_error, what);
}
//----------------------------------------------------------------------------------------------------
const fs::path& wallet2::path() const
{
  return m_wallet_file;
}
//----------------------------------------------------------------------------------------------------
void wallet2::store()
{
  if (!m_wallet_file.empty())
    store_to("", epee::wipeable_string());
}
//----------------------------------------------------------------------------------------------------
void wallet2::store_to(const fs::path &path, const epee::wipeable_string &password)
{
  trim_hashchain();

  // if file is the same, we do:
  // 1. save wallet to the *.new file
  // 2. remove old wallet file
  // 3. rename *.new to wallet_name

  // handle if we want just store wallet state to current files (ex store() replacement);
  std::error_code ec;
  bool same_file = path.empty() || (fs::exists(path, ec) && fs::equivalent(m_wallet_file, path, ec));

  if (!same_file)
  {
    // check if we want to store to directory which doesn't exists yet
    auto parent_path = path.parent_path();

    // if path is not exists, try to create it
    if (!parent_path.empty() &&  !fs::exists(parent_path))
      fs::create_directories(parent_path);
  }

  // get wallet cache data
  std::optional<wallet2::cache_file_data> cache_file_data = get_cache_file_data(password);
  THROW_WALLET_EXCEPTION_IF(!cache_file_data, error::wallet_internal_error, "failed to generate wallet cache data");

  const auto& old_file = m_wallet_file;
  const auto& old_keys_file = m_keys_file;
  fs::path old_address_file = m_wallet_file;
  old_address_file += ".address.txt";
  const auto& old_mms_file = m_mms_file;

  THROW_WALLET_EXCEPTION_IF(m_is_background_wallet && !same_file, error::wallet_internal_error,
    "Cannot save background wallet files to a different location");

  // save keys to the new file
  // if we here, main wallet file is saved and we only need to save keys and address files
  if (!same_file) {
    prepare_file_names(path);
    bool r = store_keys(m_keys_file, password, false);
    THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, m_keys_file);
    if (fs::exists(old_address_file))
    {
      // save address to the new file
      fs::path address_file = path;
      address_file += ".address.txt";
      r = tools::dump_file(address_file, m_account.get_public_address_str(m_nettype));
      THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, m_wallet_file);
      // remove old address file
      if (!fs::remove(old_address_file, ec))
        LOG_ERROR("error removing file: " << old_address_file << ": " << ec.message());
    }
    // remove old wallet file
    if (!fs::remove(old_file, ec))
      LOG_ERROR("error removing file: " << old_file << ": " << ec.message());
    // remove old keys file
    if (!fs::remove(old_keys_file, ec))
      LOG_ERROR("error removing file: " << old_keys_file << ": " << ec.message());
    // remove old message store file
    if (fs::exists(old_mms_file, ec) && !fs::remove(old_mms_file, ec))
      LOG_ERROR("error removing file: " << old_mms_file << ": " << ec.message());
  } else if (m_background_sync_type == BackgroundSyncCustomPassword && m_background_syncing && !m_is_background_wallet) {
    // We're background syncing, so store the wallet cache as a background cache
    // keeping the background sync data
    try
    {
      THROW_WALLET_EXCEPTION_IF(!m_custom_background_key, error::wallet_internal_error, "Custom background key not set");
      store_background_cache(m_custom_background_key.value(), false/*do_reset_background_sync_data*/);
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to store background cache while background syncing: " << e.what());
    }
    return;
  }else {
    // save to new file
    fs::path new_file = m_wallet_file;
    new_file += ".new";

    try {
      fs::ofstream ostr{new_file, std::ios_base::binary | std::ios_base::trunc};
      serialization::binary_archiver oar{ostr};
      serialization::serialize(oar, *cache_file_data);
    } catch (const std::exception& e) {
      THROW_WALLET_EXCEPTION(error::file_save_error, new_file);
    }

    // here we have "*.new" file, we need to rename it to be without ".new"
    std::error_code e;
#ifdef WIN32
    // std::filesystem on Windows seems buggy: the standard requires that it overwrites
    // (atomically), but it doesn't and instead fails when the file already exists, so manually
    // remove it first.  If it fails then just ignore it and let the rename try anyway.
    fs::remove(m_wallet_file, e);
#endif
    fs::rename(new_file, m_wallet_file, e);
    THROW_WALLET_EXCEPTION_IF(e, error::file_save_error, m_wallet_file, e);
  }

  if (m_message_store.get_active())
  {
    // While the "m_message_store" object of course always exist, a file for the message
    // store should only exist if the MMS is really active
    m_message_store.write_to_file(get_multisig_wallet_state(), m_mms_file);
  }

  if (m_background_sync_type == BackgroundSyncCustomPassword && !m_background_syncing && !m_is_background_wallet)
  {
    // Update the background wallet cache when we store the main wallet cache
    // Note: if background syncing when this is called, it means the background
    // wallet is open and was already stored above
    try
    {
      THROW_WALLET_EXCEPTION_IF(!m_custom_background_key, error::wallet_internal_error, "Custom background key not set");
      store_background_cache(m_custom_background_key.value(), true/*do_reset_background_sync_data*/);
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to update background cache: " << e.what());
    }
  }
}
//----------------------------------------------------------------------------------------------------
std::optional<wallet2::cache_file_data> wallet2::get_cache_file_data(const epee::wipeable_string &passwords)
{
  trim_hashchain();
  try
  {
    std::stringstream oss;
    boost::archive::portable_binary_oarchive ar(oss);
    ar << *this;

    std::optional<wallet2::cache_file_data> cache_file_data = (wallet2::cache_file_data) {};
    cache_file_data->cache_data = oss.str();
    std::string cipher;
    cipher.resize(cache_file_data->cache_data.size());
    cache_file_data->iv = crypto::rand<crypto::chacha_iv>();
    crypto::chacha20(cache_file_data->cache_data.data(), cache_file_data->cache_data.size(), get_cache_key(), cache_file_data->iv, &cipher[0]);
    cache_file_data->cache_data = cipher;
    return cache_file_data;
  }
  catch(...)
  {
    return std::nullopt;
  }
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::balance(uint32_t index_major, bool strict) const
{
  uint64_t amount = 0;
  if(m_light_wallet)
    return m_light_wallet_unlocked_balance;
  for (const auto& i : balance_per_subaddress(index_major, strict))
    amount += i.second;
  return amount;
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::unlocked_balance(uint32_t index_major, bool strict, uint64_t *blocks_to_unlock, uint64_t *time_to_unlock) const
{
  uint64_t amount = 0;
  if (blocks_to_unlock)
    *blocks_to_unlock = 0;
  if (time_to_unlock)
    *time_to_unlock = 0;
  if(m_light_wallet)
    return m_light_wallet_balance;
  for (const auto& i : unlocked_balance_per_subaddress(index_major, strict))
  {
    amount += i.second.first;
    if (blocks_to_unlock && i.second.second.first > *blocks_to_unlock)
      *blocks_to_unlock = i.second.second.first;
    if (time_to_unlock && i.second.second.second > *time_to_unlock)
      *time_to_unlock = i.second.second.second;
  }
  return amount;
}
//----------------------------------------------------------------------------------------------------
std::map<uint32_t, uint64_t> wallet2::balance_per_subaddress(uint32_t index_major, bool strict) const
{
  std::map<uint32_t, uint64_t> amount_per_subaddr;
  for (const auto& td: m_transfers)
  {
    if (td.m_subaddr_index.major == index_major && td.m_token_id == crypto::null_tid && !is_spent(td, strict) && !td.m_frozen)
    {
      auto found = amount_per_subaddr.find(td.m_subaddr_index.minor);
      if (found == amount_per_subaddr.end())
        amount_per_subaddr[td.m_subaddr_index.minor] = td.amount();
      else
        found->second += td.amount();
    }
  }
  if (!strict)
  {
   for (const auto& utx: m_unconfirmed_txs)
   {
    if (utx.second.m_subaddr_account == index_major && utx.second.m_state != wallet2::unconfirmed_transfer_details::failed)
    {
      // all changes go to 0-th subaddress (in the current subaddress account)
      auto found = amount_per_subaddr.find(0);
      if (found == amount_per_subaddr.end())
        amount_per_subaddr[0] = utx.second.m_change;
      else
        found->second += utx.second.m_change;
    }
   }
  }
  return amount_per_subaddr;
}
//----------------------------------------------------------------------------------------------------
std::map<uint32_t, std::pair<uint64_t, std::pair<uint64_t, uint64_t>>> wallet2::unlocked_balance_per_subaddress(uint32_t index_major, bool strict) const
{
  std::map<uint32_t, std::pair<uint64_t, std::pair<uint64_t, uint64_t>>> amount_per_subaddr;
  const uint64_t blockchain_height = get_blockchain_current_height();
  const uint64_t now = time(NULL);
  for(const transfer_details& td: m_transfers)
  {
    if(td.m_subaddr_index.major == index_major && td.m_token_id == crypto::null_tid && !is_spent(td, strict) && !td.m_frozen)
    {
      uint64_t amount = 0, blocks_to_unlock = 0, time_to_unlock = 0;
      if (is_transfer_unlocked(td))
      {
        amount = td.amount();
        blocks_to_unlock = 0;
        time_to_unlock = 0;
      }
      else
      {
        uint64_t unlock_height = td.m_unmined_flash && td.m_block_height == 0 ? blockchain_height : td.m_block_height;
        unlock_height += std::max<uint64_t>(DEFAULT_TX_SPENDABLE_AGE_V17, LOCKED_TX_ALLOWED_DELTA_BLOCKS);
        if (td.m_tx.unlock_time < MAX_BLOCK_NUMBER && td.m_tx.unlock_time > unlock_height)
          unlock_height = td.m_tx.unlock_time;
        uint64_t unlock_time = td.m_tx.unlock_time >= MAX_BLOCK_NUMBER ? td.m_tx.unlock_time : 0;
        blocks_to_unlock = unlock_height > blockchain_height ? unlock_height - blockchain_height : 0;
        time_to_unlock = unlock_time > now ? unlock_time - now : 0;
        amount = 0;
      }
      auto found = amount_per_subaddr.find(td.m_subaddr_index.minor);
      if (found == amount_per_subaddr.end())
        amount_per_subaddr[td.m_subaddr_index.minor] = std::make_pair(amount, std::make_pair(blocks_to_unlock, time_to_unlock));
      else
      {
        found->second.first += amount;
        found->second.second.first = std::max(found->second.second.first, blocks_to_unlock);
        found->second.second.second = std::max(found->second.second.second, time_to_unlock);
      }
    }
  }
  return amount_per_subaddr;
}
//----------------------------------------------------------------------------------------------------
std::map<uint32_t, std::unordered_map<crypto::token_id, uint64_t>> wallet2::token_balances_per_subaddress(uint32_t index_major, bool strict) const
{
  std::map<uint32_t, std::unordered_map<crypto::token_id, uint64_t>> amount_per_subaddr;
  for (const auto& td : m_transfers)
  {
    if (td.m_subaddr_index.major != index_major || td.m_token_id == crypto::null_tid)
      continue;
    if (is_spent(td, strict) || td.m_frozen)
      continue;
    if (strict && !is_transfer_unlocked(td))
      continue;

    amount_per_subaddr[td.m_subaddr_index.minor][td.m_token_id] += td.amount();
  }
  return amount_per_subaddr;
}
//----------------------------------------------------------------------------------------------------
std::map<uint32_t, std::unordered_map<crypto::token_id, uint64_t>> wallet2::unlocked_token_balances_per_subaddress(uint32_t index_major, bool strict) const
{
  return token_balances_per_subaddress(index_major, strict);
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::balance_all(bool strict) const
{
  uint64_t r = 0;
  for (uint32_t index_major = 0; index_major < get_num_subaddress_accounts(); ++index_major)
    r += balance(index_major, strict);
  return r;
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::unlocked_balance_all(bool strict, uint64_t *blocks_to_unlock, uint64_t *time_to_unlock) const
{
  uint64_t r = 0;
  if (blocks_to_unlock)
    *blocks_to_unlock = 0;
  if (time_to_unlock)
    *time_to_unlock = 0;

  for (uint32_t index_major = 0; index_major < get_num_subaddress_accounts(); ++index_major)
  {
    uint64_t local_blocks_to_unlock, local_time_to_unlock;
    r += unlocked_balance(index_major, strict, blocks_to_unlock ? &local_blocks_to_unlock : NULL, time_to_unlock ? &local_time_to_unlock : NULL);
    if (blocks_to_unlock)
      *blocks_to_unlock = std::max(*blocks_to_unlock, local_blocks_to_unlock);
    if (time_to_unlock)
      *time_to_unlock = std::max(*time_to_unlock, local_time_to_unlock);
  }
  return r;
}
//----------------------------------------------------------------------------------------------------
// HF22: returns total unspent balance grouped by token_id for the given account
std::unordered_map<crypto::token_id, uint64_t>
wallet2::token_balances(uint32_t subaddr_index_major, bool strict) const
{
  std::unordered_map<crypto::token_id, uint64_t> result;
  for (const auto& td : m_transfers)
  {
    if (td.m_spent)    continue;
    // Frozen outputs are never selected for spending, so they must not be
    // reported as balance (matches balance() and token_balances_per_subaddress()).
    if (td.m_frozen)   continue;
    if (!td.is_zyphora()) continue;
    if (td.m_token_id == crypto::null_tid) continue;
    if (td.m_subaddr_index.major != subaddr_index_major) continue;
    if (strict && !is_transfer_unlocked(td)) continue;
    result[td.m_token_id] += td.m_amount;
  }
  return result;
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_transfers(wallet2::transfer_container& incoming_transfers) const
{
  incoming_transfers = m_transfers;
}
//------------------------------------------------------------------------------------------------------------------------------
static void set_confirmations(wallet::transfer_view &entry, uint64_t blockchain_height, uint64_t block_reward)
{
  if (entry.height >= blockchain_height || (entry.height == 0 && (entry.flash_mempool || entry.type == "pending" || entry.type == "pool")))
    entry.confirmations = 0;
  else
    entry.confirmations = blockchain_height - entry.height;

  if (block_reward == 0 || entry.flash_mempool || entry.was_flash)
    entry.suggested_confirmations_threshold = 0;
  else
    entry.suggested_confirmations_threshold = (entry.amount + block_reward - 1) / block_reward;
}
//----------------------------------------------------------------------------------------------------
wallet::transfer_view wallet2::make_transfer_view(const crypto::hash &txid, const crypto::hash &payment_id, const tools::wallet2::payment_details &pd) const
{
  wallet::transfer_view result = {};
  result.txid = tools::type_to_hex(pd.m_tx_hash);
  result.hash = txid;
  result.payment_id = tools::type_to_hex(payment_id);
  if (result.payment_id.substr(16).find_first_not_of('0') == std::string::npos)
    result.payment_id = result.payment_id.substr(0,16);
  result.height = pd.m_block_height;
  result.timestamp = pd.m_timestamp;
  result.amount = pd.m_amount;
  result.unlock_time = pd.m_unlock_time;
  result.fee = pd.m_fee;
  result.note = get_tx_note(pd.m_tx_hash);
  result.pay_type = pd.m_type;
  // The payment record holds the token id of the output it was made from. A
  // BDX payment must stay BDX even when the same transaction also pays a token.
  result.token_id = pd.is_token() ? tools::type_to_hex(pd.m_token_id) : "";
  result.subaddr_index = pd.m_subaddr_index;
  result.subaddr_indices.push_back(pd.m_subaddr_index);
  result.address = get_subaddress_as_str(pd.m_subaddr_index);
  result.confirmed = true;
  result.flash_mempool = pd.m_unmined_flash;
  result.was_flash = pd.m_was_flash;
  // TODO(sacha): is this just for in or also coinbase?
  const bool unlocked = is_transfer_unlocked(result.unlock_time, result.height, result.flash_mempool);
  result.locked = !unlocked;
  result.lock_msg = unlocked ? "unlocked" : "locked";
  set_confirmations(result, get_blockchain_current_height(), get_last_block_reward());
  result.checkpointed = (result.height == 0 && pd.m_unmined_flash ? false : result.height <= m_immutable_height);
  return result;
}
//------------------------------------------------------------------------------------------------------------------------------
wallet::transfer_view wallet2::wallet2::make_transfer_view(const crypto::hash &txid, const tools::wallet2::confirmed_transfer_details &pd) const
{
  wallet::transfer_view result = {};
  result.txid = tools::type_to_hex(txid);
  result.hash = txid;
  result.payment_id = tools::type_to_hex(pd.m_payment_id);
  if (result.payment_id.substr(16).find_first_not_of('0') == std::string::npos)
    result.payment_id = result.payment_id.substr(0,16);
  result.height = pd.m_block_height;
  result.timestamp = pd.m_timestamp;
  result.unlock_time = pd.m_unlock_time;
  result.locked = !is_transfer_unlocked(pd.m_unlock_time, pd.m_block_height, false);
  result.lock_msg = result.locked ? "locked" : "unlocked";
  result.fee = pd.m_amount_in - pd.m_amount_out;
  uint64_t change = pd.m_change == (uint64_t)-1 ? 0 : pd.m_change; // change may not be known
  result.amount = pd.m_amount_in - change - result.fee;
  result.note = get_tx_note(txid);

  crypto::token_id deduced_token_id = crypto::null_tid;
  if (pd.m_pay_type == wallet::pay_type::register_token || pd.m_pay_type == wallet::pay_type::mint_token || pd.m_pay_type == wallet::pay_type::update_token || pd.m_pay_type == wallet::pay_type::burn_token)
  {
    for (auto it = m_transfers.rbegin(); it != m_transfers.rend(); ++it)
    {
      if (it->m_txid == txid && it->m_token_id != crypto::null_tid)
      {
        deduced_token_id = it->m_token_id;
        break;
      }
    }
  }
  if (deduced_token_id == crypto::null_tid)
  {
    for (const auto& ring : pd.m_rings)
    {
      auto it = m_key_images.find(ring.first);
      if (it != m_key_images.end()) {
        deduced_token_id = m_transfers[it->second].m_token_id;
        if (deduced_token_id != crypto::null_tid)
          break;
      }
    }
  }

  bool has_any_zyphora_dest = false;
  for (const auto& d : pd.m_dests) {
    if (d.is_zyphora()) {
      has_any_zyphora_dest = true;
      break;
    }
  }

  for (const auto &d: pd.m_dests) {
    crypto::token_id actual_token_id = (d.is_zyphora() || has_any_zyphora_dest) ? d.token_id : deduced_token_id;
    bool is_zyphora = actual_token_id != crypto::null_tid;
    if (d.amount == 0 && is_zyphora)
      continue;
    if (d.addr == cryptonote::null_address)
      continue;
    result.destinations.push_back({});
    auto& td = result.destinations.back();
    td.amount = d.amount;
    td.address = d.address(nettype(), pd.m_payment_id);
    if (is_zyphora)
      td.token_id = tools::type_to_hex(actual_token_id);
  }

  result.pay_type = pd.m_pay_type;
  if (pd.m_pay_type == wallet::pay_type::burn_token && deduced_token_id != crypto::null_tid)
  {
    result.token_id = tools::type_to_hex(deduced_token_id);
    uint64_t spent_token = 0;
    for (const auto& ring : pd.m_rings) {
      auto it = m_key_images.find(ring.first);
      if (it != m_key_images.end() && m_transfers[it->second].m_token_id == deduced_token_id) {
        spent_token += m_transfers[it->second].amount();
      }
    }
    uint64_t received_token = 0;
    for (auto it = m_transfers.rbegin(); it != m_transfers.rend(); ++it) {
      if (it->m_txid == txid && it->m_token_id == deduced_token_id)
        received_token += it->amount();
    }
    result.amount = spent_token > received_token ? spent_token - received_token : 0;
  }
  else if ((pd.m_pay_type == wallet::pay_type::register_token || pd.m_pay_type == wallet::pay_type::mint_token) && deduced_token_id != crypto::null_tid)
  {
    result.token_id = tools::type_to_hex(deduced_token_id);
    uint64_t received_token = 0;
    for (auto it = m_transfers.rbegin(); it != m_transfers.rend(); ++it) {
      if (it->m_txid == txid && it->m_token_id == deduced_token_id)
        received_token += it->amount();
    }
    result.amount = received_token;
  }
  else if (!pd.m_dests.empty())
  {
    crypto::token_id first_actual_token_id = crypto::null_tid;
    for (const auto& d : pd.m_dests)
    {
      crypto::token_id actual_token_id = (d.is_zyphora() || has_any_zyphora_dest) ? d.token_id : deduced_token_id;
      if (actual_token_id != crypto::null_tid)
      {
        first_actual_token_id = actual_token_id;
        break;
      }
    }
    if (first_actual_token_id != crypto::null_tid)
    {
      if (pd.m_pay_type != wallet::pay_type::register_token && pd.m_pay_type != wallet::pay_type::mint_token)
      {
        result.token_id = tools::type_to_hex(first_actual_token_id);
        result.amount = 0;
        for (const auto& d : pd.m_dests)
        {
          crypto::token_id actual_token_id = (d.is_zyphora() || has_any_zyphora_dest) ? d.token_id : deduced_token_id;
          if (actual_token_id == first_actual_token_id)
            result.amount += d.amount;
        }
      }
    }
  }
  result.subaddr_index = { pd.m_subaddr_account, 0 };
  for (uint32_t i: pd.m_subaddr_indices)
    result.subaddr_indices.push_back({pd.m_subaddr_account, i});
  result.address = get_subaddress_as_str({pd.m_subaddr_account, 0});
  result.confirmed = true;
  result.checkpointed = result.height <= m_immutable_height;
  set_confirmations(result, get_blockchain_current_height(), get_last_block_reward());
  return result;
}
//------------------------------------------------------------------------------------------------------------------------------
wallet::transfer_view wallet2::make_transfer_view(const crypto::hash &txid, const tools::wallet2::unconfirmed_transfer_details &pd) const
{
  wallet::transfer_view result = {};
  bool is_failed = pd.m_state == tools::wallet2::unconfirmed_transfer_details::failed;
  result.txid = tools::type_to_hex(txid);
  result.hash = txid;
  result.payment_id = tools::type_to_hex(pd.m_payment_id);
  if (result.payment_id.substr(16).find_first_not_of('0') == std::string::npos)
    result.payment_id = result.payment_id.substr(0,16);
  result.height = 0;
  result.timestamp = pd.m_timestamp;
  result.fee = pd.m_amount_in - pd.m_amount_out;
  result.amount = pd.m_amount_in - pd.m_change - result.fee;
  result.unlock_time = pd.m_tx.unlock_time;
  result.locked = true;
  result.lock_msg = "locked";
  result.note = get_tx_note(txid);

  crypto::token_id deduced_token_id = crypto::null_tid;
  if (pd.m_pay_type == wallet::pay_type::register_token || pd.m_pay_type == wallet::pay_type::mint_token || pd.m_pay_type == wallet::pay_type::update_token || pd.m_pay_type == wallet::pay_type::burn_token)
  {
    for (auto it = m_transfers.rbegin(); it != m_transfers.rend(); ++it)
    {
      if (it->m_txid == txid && it->m_token_id != crypto::null_tid)
      {
        deduced_token_id = it->m_token_id;
        break;
      }
    }
  }
  if (deduced_token_id == crypto::null_tid)
  {
    for (const auto& ring : pd.m_rings)
    {
      auto it = m_key_images.find(ring.first);
      if (it != m_key_images.end()) {
        deduced_token_id = m_transfers[it->second].m_token_id;
        if (deduced_token_id != crypto::null_tid)
          break;
      }
    }
  }

  bool has_any_zyphora_dest = false;
  for (const auto& d : pd.m_dests) {
    if (d.is_zyphora()) {
      has_any_zyphora_dest = true;
      break;
    }
  }

  for (const auto &d: pd.m_dests) {
    crypto::token_id actual_token_id = (d.is_zyphora() || has_any_zyphora_dest) ? d.token_id : deduced_token_id;
    bool is_zyphora = actual_token_id != crypto::null_tid;
    if (d.amount == 0 && is_zyphora)
      continue;
    if (d.addr == cryptonote::null_address)
      continue;
    result.destinations.push_back({});
    auto& td = result.destinations.back();
    td.amount = d.amount;
    td.address = d.address(nettype(), pd.m_payment_id);
    if (is_zyphora)
      td.token_id = tools::type_to_hex(actual_token_id);
  }

  result.pay_type = pd.m_pay_type;
  result.type = is_failed ? "failed" : "pending";
  if (pd.m_pay_type == wallet::pay_type::burn_token && deduced_token_id != crypto::null_tid)
  {
    result.token_id = tools::type_to_hex(deduced_token_id);
    uint64_t spent_token = 0;
    for (const auto& ring : pd.m_rings) {
      auto it = m_key_images.find(ring.first);
      if (it != m_key_images.end() && m_transfers[it->second].m_token_id == deduced_token_id) {
        spent_token += m_transfers[it->second].amount();
      }
    }
    uint64_t received_token = 0;
    for (auto it = m_transfers.rbegin(); it != m_transfers.rend(); ++it) {
      if (it->m_txid == txid && it->m_token_id == deduced_token_id)
        received_token += it->amount();
    }
    result.amount = spent_token > received_token ? spent_token - received_token : 0;
  }
  else if ((pd.m_pay_type == wallet::pay_type::register_token || pd.m_pay_type == wallet::pay_type::mint_token) && deduced_token_id != crypto::null_tid)
  {
    result.token_id = tools::type_to_hex(deduced_token_id);
    uint64_t received_token = 0;
    for (auto it = m_transfers.rbegin(); it != m_transfers.rend(); ++it) {
      if (it->m_txid == txid && it->m_token_id == deduced_token_id)
        received_token += it->amount();
    }
    result.amount = received_token;
  }
  else if (!pd.m_dests.empty())
  {
    crypto::token_id first_actual_token_id = crypto::null_tid;
    for (const auto& d : pd.m_dests)
    {
      crypto::token_id actual_token_id = (d.is_zyphora() || has_any_zyphora_dest) ? d.token_id : deduced_token_id;
      if (actual_token_id != crypto::null_tid)
      {
        first_actual_token_id = actual_token_id;
        break;
      }
    }
    if (first_actual_token_id != crypto::null_tid)
    {
      if (pd.m_pay_type != wallet::pay_type::register_token && pd.m_pay_type != wallet::pay_type::mint_token)
      {
        result.token_id = tools::type_to_hex(first_actual_token_id);
        result.amount = 0;
        for (const auto& d : pd.m_dests)
        {
          crypto::token_id actual_token_id = (d.is_zyphora() || has_any_zyphora_dest) ? d.token_id : deduced_token_id;
          if (actual_token_id == first_actual_token_id)
            result.amount += d.amount;
        }
      }
    }
  }
  result.subaddr_index = { pd.m_subaddr_account, 0 };
  for (uint32_t i: pd.m_subaddr_indices)
    result.subaddr_indices.push_back({pd.m_subaddr_account, i});
  result.address = get_subaddress_as_str({pd.m_subaddr_account, 0});
  set_confirmations(result, get_blockchain_current_height(), get_last_block_reward());
  return result;
}
//------------------------------------------------------------------------------------------------------------------------------
wallet::transfer_view wallet2::make_transfer_view(const crypto::hash &payment_id, const tools::wallet2::pool_payment_details &ppd) const
{
  wallet::transfer_view result = {};
  const tools::wallet2::payment_details &pd = ppd.m_pd;
  result.txid = tools::type_to_hex(pd.m_tx_hash);
  result.hash = pd.m_tx_hash;
  result.payment_id = tools::type_to_hex(payment_id);
  if (result.payment_id.substr(16).find_first_not_of('0') == std::string::npos)
    result.payment_id = result.payment_id.substr(0,16);
  result.height = 0;
  result.timestamp = pd.m_timestamp;
  result.amount = pd.m_amount;
  result.unlock_time = pd.m_unlock_time;
  result.locked = true;
  result.fee = pd.m_fee;
  result.note = get_tx_note(pd.m_tx_hash);
  result.double_spend_seen = ppd.m_double_spend_seen;
  result.pay_type = wallet::pay_type::unspecified;
  result.type = "pool";
  // The payment record holds the token id of the output it was made from. A
  // BDX payment must stay BDX even when the same transaction also pays a token.
  result.token_id = pd.is_token() ? tools::type_to_hex(pd.m_token_id) : "";
  result.subaddr_index = pd.m_subaddr_index;
  result.subaddr_indices.push_back(pd.m_subaddr_index);
  result.address = get_subaddress_as_str(pd.m_subaddr_index);
  set_confirmations(result, get_blockchain_current_height(), get_last_block_reward());
  return result;
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_transfers(get_transfers_args_t args, std::vector<wallet::transfer_view>& transfers)
{
  std::optional<uint32_t> account_index = args.account_index;
  if (args.all_accounts)
  {
    account_index = std::nullopt;
    args.subaddr_indices.clear();
  }
  if (args.filter_by_height)
  {
    args.max_height = std::max<uint64_t>(args.max_height, args.min_height);
    args.max_height = std::min<uint64_t>(args.max_height, MAX_BLOCK_NUMBER);
  }

  int args_count = args.in + args.out + args.stake + args.pending + args.failed + args.pool + args.coinbase;
  if (args_count == 0) args.in = args.out = args.stake = args.pending = args.failed = args.pool = args.coinbase = true;

  std::list<std::pair<crypto::hash, tools::wallet2::payment_details>> in;
  std::list<std::pair<crypto::hash, tools::wallet2::confirmed_transfer_details>> out;
  std::list<std::pair<crypto::hash, tools::wallet2::unconfirmed_transfer_details>> pending_or_failed;
  std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> pool;
  const bool include_token_creation_as_in = args.in && !args.out;

  MDEBUG("Getting transfers of type(s) " << (args.in ? "in " : "") << (args.out ? "out " : "") << (args.pending ? "pending " : "") << (args.failed ? "failed " : "")
      << (args.pool ? "pool " : "") << " for heights in [" << args.min_height << "," << args.max_height << "]");

  size_t size = 0;
  if (args.in)
  {
    get_payments(in, args.min_height, args.max_height, account_index, args.subaddr_indices);
    size += in.size();
  }

  if (args.out || args.stake || include_token_creation_as_in)
  {
    get_payments_out(out, args.min_height, args.max_height, account_index, args.subaddr_indices);
    size += out.size();
  }

  if (args.pending || args.failed)
  {
    get_unconfirmed_payments_out(pending_or_failed, account_index, args.subaddr_indices);
    size += pending_or_failed.size();
  }

  if (args.pool)
  {
    get_unconfirmed_payments(pool, account_index, args.subaddr_indices);
    size += pool.size();
  }

  // Fill transfers
  transfers.reserve(size);
  for (const auto &i : in)
  {
    bool is_deploy_or_mint = false;
    for (const auto& o : out) {
      if (o.first == i.second.m_tx_hash && (o.second.m_pay_type == wallet::pay_type::register_token || o.second.m_pay_type == wallet::pay_type::mint_token)) {
        is_deploy_or_mint = true; break;
      }
    }
    if (!is_deploy_or_mint) {
      for (const auto& pof : pending_or_failed) {
        if (pof.first == i.second.m_tx_hash && (pof.second.m_pay_type == wallet::pay_type::register_token || pof.second.m_pay_type == wallet::pay_type::mint_token)) {
          is_deploy_or_mint = true; break;
        }
      }
    }
    if (!is_deploy_or_mint)
      transfers.push_back(make_transfer_view(i.second.m_tx_hash, i.first, i.second));
  }
  for (const auto &o : out)
  {
    const bool is_token_creation = o.second.m_pay_type == wallet::pay_type::register_token ||
                                   o.second.m_pay_type == wallet::pay_type::mint_token;
    bool add_entry = args.out || args.stake;
    if (include_token_creation_as_in && is_token_creation)
      add_entry = true;
    if (args.stake && args_count == 1)
      add_entry = o.second.m_pay_type == wallet::pay_type::stake;
    if (args.bns && args_count == 1)
      add_entry = o.second.m_pay_type == wallet::pay_type::bns;
    if (args.coin_burn && args_count == 1)
      add_entry = o.second.m_pay_type == wallet::pay_type::coin_burn;

    if (add_entry)
      transfers.push_back(make_transfer_view(o.first, o.second));
  }
  for (const auto &pof : pending_or_failed)
  {
    bool is_failed = pof.second.m_state == tools::wallet2::unconfirmed_transfer_details::failed;
    if (is_failed ? args.failed : args.pending)
      transfers.push_back(make_transfer_view(pof.first, pof.second));
  }
  for (const auto &p : pool)
    transfers.push_back(make_transfer_view(p.first, p.second));

  std::sort(transfers.begin(), transfers.end(), [](const auto& a, const auto& b) -> bool {
    if (a.confirmed != b.confirmed)
      return a.confirmed;
    if (a.flash_mempool != b.flash_mempool)
      return b.flash_mempool;
    if (a.height != b.height)
      return a.height < b.height;
    if (a.timestamp != b.timestamp)
      return a.timestamp < b.timestamp;
    return a.hash < b.hash;
  });
}

std::string wallet2::transfers_to_csv(const std::vector<wallet::transfer_view> &transfers, bool formatting, std::function<std::pair<std::string, uint8_t>(const crypto::token_id&)> get_token_info) const
{
  std::map<crypto::token_id, uint64_t> running_balances;
  auto title_formatter = "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n";
  auto data_formatter = "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n";
  if (formatting)
  {
    title_formatter = "{:>8s}, {:>9s}, {:>9s}, {:>12s}, {:^23s}, {:^9s}, {:^21s}, {:>21s}, {:^64s}, {:^16s}, {:^21s}, {:^97s}, {:>21s}, {:>5s}, {:s}\n";
    data_formatter = "{:>8s}, {:>9s}, {:>9s}, {:>12s}, {:>23s}, {:>9s}, {:>21s}, {:>21s}, {:>64s}, {:^16s}, {:>21s}, {:>97s}, {:^21s}, {:^5s}, {:s}\n";
  }
  std::stringstream output;
  output << fmt::format(title_formatter, tr("block"), tr("type"), tr("lock"), tr("checkpointed"), tr("timestamp"), tr("token"), tr("amount"), tr("running balance"), tr("hash"), tr("payment ID"), tr("fee"), tr("destination"), tr("amount"), tr("index"), tr("note"));
  for (const auto &transfer : transfers)
  {
    crypto::token_id tid = crypto::null_tid;
    if (!transfer.token_id.empty())
      tools::hex_to_type(transfer.token_id, tid);

    std::string ticker = "BDX";
    uint8_t dp = beldex::DISPLAY_DECIMAL_POINT;
    if (tid != crypto::null_tid && get_token_info)
    {
      auto info = get_token_info(tid);
      if (!info.first.empty()) ticker = info.first;
      dp = info.second;
    }
    else if (tid != crypto::null_tid)
    {
      ticker = transfer.token_id;
      dp = 0; // If we can't fetch it, display atomic units
    }

    switch (transfer.pay_type)
    {
    case wallet::pay_type::in:
    case wallet::pay_type::miner:
    case wallet::pay_type::master_node:
    case wallet::pay_type::governance:
      running_balances[tid] += transfer.amount;
      break;
    case wallet::pay_type::stake:
    case wallet::pay_type::bns:
      running_balances[crypto::null_tid] -= transfer.fee;
      break;
    case wallet::pay_type::out:
      running_balances[tid] -= transfer.amount;
      running_balances[crypto::null_tid] -= transfer.fee;
      break;
    default:
      MERROR("Warning: Unhandled pay type, this is most likely a developer error, please report it to the Beldex developers.");
      break;
    }

    std::string indices;
    for (auto &index : transfer.subaddr_indices)
    {
      if (!indices.empty())
        indices += ",";
      indices += std::to_string(index.minor);
    }
    if (transfer.subaddr_indices.size() > 1)
      indices = '"' + indices + '"';
    output << fmt::format(data_formatter, (transfer.type.size() ? transfer.type : std::to_string(transfer.height)), pay_type_string(transfer.pay_type), transfer.lock_msg, (transfer.checkpointed ? "checkpointed" : "no"), tools::get_human_readable_timestamp(transfer.timestamp), ticker, cryptonote::print_token_amount(transfer.amount, dp), cryptonote::print_token_amount(running_balances[tid], dp), transfer.txid, transfer.payment_id, cryptonote::print_money(transfer.fee), (transfer.destinations.size() ? transfer.destinations.front().address : "-"), (transfer.destinations.size() ? cryptonote::print_token_amount(transfer.destinations.front().amount, dp) : ""), indices, transfer.note);

    if (transfer.destinations.size() <= 1)
      continue;

    // print subsequent destination addresses and amounts
    // (start at begin + 1 with std::next)
    for (auto it = std::next(transfer.destinations.cbegin()); it != transfer.destinations.cend(); ++it)
    {
      output << fmt::format(data_formatter, "", "", "", "", "", "", "", "", "", "", "", it->address, cryptonote::print_token_amount(it->amount, dp), "", "");
    }
  }
  return output.str();
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_payments(const crypto::hash& payment_id, std::list<wallet2::payment_details>& payments, uint64_t min_height, const std::optional<uint32_t>& subaddr_account, const std::set<uint32_t>& subaddr_indices) const
{
  auto range = m_payments.equal_range(payment_id);
  std::for_each(range.first, range.second, [&payments, &min_height, &subaddr_account, &subaddr_indices](const payment_container::value_type& x) {
      if (min_height <= x.second.m_block_height &&
          (!subaddr_account || *subaddr_account == x.second.m_subaddr_index.major) &&
          (subaddr_indices.empty() || subaddr_indices.count(x.second.m_subaddr_index.minor) == 1))
      {
      payments.push_back(x.second);
      }
      });
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_payments(std::list<std::pair<crypto::hash,wallet2::payment_details>>& payments, uint64_t min_height, uint64_t max_height, const std::optional<uint32_t>& subaddr_account, const std::set<uint32_t>& subaddr_indices) const
{
  auto range = std::make_pair(m_payments.begin(), m_payments.end());
  std::for_each(range.first, range.second, [&payments, &min_height, &max_height, &subaddr_account, &subaddr_indices](const payment_container::value_type& x) {
      if (min_height <= x.second.m_block_height && max_height >= x.second.m_block_height &&
          (!subaddr_account || *subaddr_account == x.second.m_subaddr_index.major) &&
          (subaddr_indices.empty() || subaddr_indices.count(x.second.m_subaddr_index.minor) == 1))
      {
      payments.push_back(x);
      }
      });
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_payments_out(std::list<std::pair<crypto::hash,wallet2::confirmed_transfer_details>>& confirmed_payments,
    uint64_t min_height, uint64_t max_height, const std::optional<uint32_t>& subaddr_account, const std::set<uint32_t>& subaddr_indices) const
{
  for (auto i = m_confirmed_txs.begin(); i != m_confirmed_txs.end(); ++i) {
    if (i->second.m_block_height < min_height || i->second.m_block_height > max_height)
      continue;
    if (subaddr_account && *subaddr_account != i->second.m_subaddr_account)
      continue;
    if (!subaddr_indices.empty() && std::count_if(i->second.m_subaddr_indices.begin(), i->second.m_subaddr_indices.end(), [&subaddr_indices](uint32_t index) { return subaddr_indices.count(index) == 1; }) == 0)
      continue;
    confirmed_payments.push_back(*i);
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_unconfirmed_payments_out(std::list<std::pair<crypto::hash,wallet2::unconfirmed_transfer_details>>& unconfirmed_payments, const std::optional<uint32_t>& subaddr_account, const std::set<uint32_t>& subaddr_indices) const
{
  for (auto i = m_unconfirmed_txs.begin(); i != m_unconfirmed_txs.end(); ++i) {
    if (subaddr_account && *subaddr_account != i->second.m_subaddr_account)
      continue;
    if (!subaddr_indices.empty() && std::count_if(i->second.m_subaddr_indices.begin(), i->second.m_subaddr_indices.end(), [&subaddr_indices](uint32_t index) { return subaddr_indices.count(index) == 1; }) == 0)
      continue;
    unconfirmed_payments.push_back(*i);
  }
}
//----------------------------------------------------------------------------------------------------
std::optional<std::string> wallet2::resolve_address(std::string address, uint64_t height)
{

  // addr_response will have an encrypted value
  cryptonote::address_parse_info info;
  bool result = false;
  if (cryptonote::get_account_address_from_str(info, m_nettype, address))
  {
    result = true;
    return address;
  } else {
    std::string name = tools::lowercase_ascii_string(std::move(address));
    std::string reason;
    if (bns::validate_bns_name(name, &reason))
    {
      std::string b64_hashed_name = bns::name_to_base64_hash(name);
      nlohmann::json req_params{
        {"type", 1},
        {"name_hash", b64_hashed_name}
      };
      auto [success, addr_response] = resolve(req_params);
      if (success && addr_response.contains("encrypted_value") && addr_response["encrypted_value"].is_string())
      {
        std::optional<cryptonote::address_parse_info> addr_info = bns::encrypted_wallet_value_to_info(name, addr_response["encrypted_value"].get<std::string>(), addr_response["nonce"].get<std::string>());
        if (addr_info)
        {
          info = std::move(*addr_info);
          result = true;
          LOG_PRINT_L2("Resolved BNS name: "<< address << " to address: " << get_account_address_as_str(m_nettype, info.is_subaddress, info.address));
        }
      }

    } else {
      LOG_PRINT_L2("Invalid address format, could not resolve " << address);
    }
  }

  if (result)
    return get_account_address_as_str(m_nettype, info.is_subaddress, info.address);
  else
    return std::nullopt;
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_unconfirmed_payments(std::list<std::pair<crypto::hash,wallet2::pool_payment_details>>& unconfirmed_payments, const std::optional<uint32_t>& subaddr_account, const std::set<uint32_t>& subaddr_indices) const
{
  for (auto i = m_unconfirmed_payments.begin(); i != m_unconfirmed_payments.end(); ++i) {
    if ((!subaddr_account || *subaddr_account == i->second.m_pd.m_subaddr_index.major) &&
        (subaddr_indices.empty() || subaddr_indices.count(i->second.m_pd.m_subaddr_index.minor) == 1))
      unconfirmed_payments.push_back(*i);
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::rescan_spent()
{
  // This is RPC call that can take a long time if there are many outputs,
  // so we call it several times, in stripes, so we don't time out spuriously
  std::vector<int> spent_status;
  spent_status.reserve(m_transfers.size());
  const size_t chunk_size = 1000;
  for (size_t start_offset = 0; start_offset < m_transfers.size(); start_offset += chunk_size)
  {
    const size_t n_outputs = std::min<size_t>(chunk_size, m_transfers.size() - start_offset);
    MDEBUG("Calling is_key_image_spent on " << start_offset << " - " << (start_offset + n_outputs - 1) << ", out of " << m_transfers.size());
    std::vector<std::string> key_images;
    key_images.reserve(n_outputs);
    for (size_t n = start_offset; n < start_offset + n_outputs; ++n)
      key_images.push_back(tools::type_to_hex(m_transfers[n].m_key_image));

    nlohmann::json req_params{
      {"key_images", key_images}
    };
    auto kispent_res = m_http_client.json_rpc("is_key_image_spent", req_params);
    THROW_WALLET_EXCEPTION_IF(kispent_res["status"].get<std::string_view>() == rpc::STATUS_BUSY, error::daemon_busy, "is_key_image_spent");
    THROW_WALLET_EXCEPTION_IF(kispent_res["status"].get<std::string_view>() != rpc::STATUS_OK, error::is_key_image_spent_error, get_rpc_status(kispent_res["status"].get<std::string>()));
    THROW_WALLET_EXCEPTION_IF(kispent_res["spent_status"].size() != n_outputs, error::wallet_internal_error,
        "daemon returned wrong response for is_key_image_spent, wrong amounts count = " +
        std::to_string(kispent_res["spent_status"].size()) + ", expected " +  std::to_string(n_outputs));
    for (const auto &status : kispent_res["spent_status"])
      spent_status.push_back(status.get<int>());
  }

  // update spent status
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    transfer_details& td = m_transfers[i];
    // a view wallet may not know about key images
    if (!td.m_key_image_known || td.m_key_image_partial)
      continue;
    if (td.m_spent != (static_cast<rpc::IS_KEY_IMAGE_SPENT::SPENT>(spent_status[i]) != rpc::IS_KEY_IMAGE_SPENT::SPENT::UNSPENT))
    {
      if (td.m_spent)
      {
        LOG_PRINT_L0("Marking output " << i << "(" << td.m_key_image << ") as unspent, it was marked as spent");
        set_unspent(i);
        td.m_spent_height = 0;
      }
      else
      {
        LOG_PRINT_L0("Marking output " << i << "(" << td.m_key_image << ") as spent, it was marked as unspent");
        set_spent(i, td.m_spent_height);
        // unknown height, if this gets reorged, it might still be missed
      }
    }
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::rescan_blockchain(bool hard, bool refresh, bool keep_key_images)
{
  CHECK_AND_ASSERT_THROW_MES(!hard || !keep_key_images, "Cannot preserve key images on hard rescan");
  const size_t transfers_cnt = m_transfers.size();
  crypto::hash transfers_hash{};

  if(hard)
  {
    clear();
    setup_new_blockchain();
  }
  else
  {
    if (keep_key_images && refresh)
      hash_m_transfers((int64_t) transfers_cnt, transfers_hash);
    clear_soft(keep_key_images);
  }

  if (refresh)
    this->refresh(false);

  if (refresh && keep_key_images)
    finish_rescan_bc_keep_key_images(transfers_cnt, transfers_hash);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::is_transfer_unlocked(const transfer_details& td) const
{
  return is_transfer_unlocked(td.m_tx.get_unlock_time(td.m_internal_output_index), td.m_block_height, td.m_unmined_flash, &td.m_key_image);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::is_transfer_unlocked(uint64_t unlock_time, uint64_t block_height, bool unmined_flash, crypto::key_image const *key_image) const
{
  auto blockchain_height = get_blockchain_current_height();
  if (block_height == 0 && unmined_flash)
  {
    // TODO(beldex): this restriction will go away when we add Reflash support, but for now received
    // flashes still have to be mined and confirmed like regular transactions before they can be
    // spent (flash without reflash just gives you a guarantee that they will be mined).
    //
    // Guess that the flash will go into the next block (if we're wrong then the displayed
    // blocks-to-unlock count will be wrong, but that's not a huge deal).
    block_height = blockchain_height;
  }

  if(!is_tx_spendtime_unlocked(unlock_time, block_height))
    return false;

  if(block_height + DEFAULT_TX_SPENDABLE_AGE_V17 > blockchain_height)
    return false;

  if (m_offline)
    return true;

  if (!key_image) // TODO(beldex): Try make all callees always pass in a key image for accuracy
    return true;

  {
    // FIXME: can just check one here by adding a is_key_image_blacklisted
    auto [success, blacklist] = m_node_rpc_proxy.get_master_node_blacklisted_key_images();
    if (!success)
    {
      // We'll already have a log message printed containing the request failure reason
      LOG_PRINT_L1("Failed to query master node for blacklisted transfers, assuming transfer not blacklisted");
      return true;
    }

    for (auto const& entry : blacklist)
    {
      crypto::key_image check_image;
      if(!tools::hex_to_type(entry["key_image"].get<std::string_view>(), check_image))
      {
        MERROR("Failed to parse hex representation of key image: " << entry["key_image"]);
        break;
      }

      if (*key_image == check_image)
        return false;
    }
  }

  {
    const std::string primary_address = get_address_as_str();
    auto [success, master_nodes_states] = m_node_rpc_proxy.get_contributed_master_nodes(primary_address);
    if (!success)
    {
      LOG_PRINT_L1("Failed to query master node for locked transfers, assuming transfer not locked");
      return true;
    }

    for (auto const& entry : master_nodes_states)
    {
      for (auto const& contributor : entry.at("contributors"))
      {
        if (primary_address != contributor.at("address"))
          continue;

        for (auto const &contribution : contributor.at("locked_contributions"))
        {
          auto input_ki = contribution.at("key_image").get<std::string_view>();
          crypto::key_image check_image;
          if(!tools::hex_to_type(input_ki, check_image))
          {
            MERROR("Failed to parse hex representation of key image: " << input_ki);
            break;
          }

          if (*key_image == check_image)
            return false;
        }
      }
    }
  }

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::is_tx_spendtime_unlocked(uint64_t unlock_time, uint64_t block_height) const
{
  return cryptonote::rules::is_output_unlocked(unlock_time, get_blockchain_current_height(),nettype());
}
//----------------------------------------------------------------------------------------------------
namespace
{
  template<typename T>
  T pop_index(std::vector<T>& vec, size_t idx)
  {
    CHECK_AND_ASSERT_MES(!vec.empty(), T(), "Vector must be non-empty");
    CHECK_AND_ASSERT_MES(idx < vec.size(), T(), "idx out of bounds");

    T res = vec[idx];
    if (idx + 1 != vec.size())
    {
      vec[idx] = vec.back();
    }
    vec.resize(vec.size() - 1);

    return res;
  }

  template<typename T>
  T pop_random_value(std::vector<T>& vec)
  {
    CHECK_AND_ASSERT_MES(!vec.empty(), T(), "Vector must be non-empty");

    size_t idx = crypto::rand_idx(vec.size());
    return pop_index (vec, idx);
  }

  template<typename T>
  T pop_back(std::vector<T>& vec)
  {
    CHECK_AND_ASSERT_MES(!vec.empty(), T(), "Vector must be non-empty");

    T res = vec.back();
    vec.pop_back();
    return res;
  }

  template<typename T>
  void pop_if_present(std::vector<T>& vec, T e)
  {
    for (size_t i = 0; i < vec.size(); ++i)
    {
      if (e == vec[i])
      {
        pop_index (vec, i);
        return;
      }
    }
  }

  void pop_if_present(
      std::vector<token_bucket>& buckets,
      size_t idx)
  {
    for (auto& bucket : buckets)
      pop_if_present(bucket.outputs, idx);
  }

  std::vector<size_t>* find_token_bucket(
      std::vector<token_bucket>& buckets,
      const crypto::token_id& token_id,
      uint32_t preferred_minor)
  {
    if (token_id == crypto::null_tid)
      return nullptr;

    auto it = std::find_if(buckets.begin(), buckets.end(), [&](const auto& bucket) {
      return bucket.token_id == token_id && bucket.subaddr_minor == preferred_minor && !bucket.outputs.empty();
    });
    if (it == buckets.end())
    {
      it = std::find_if(buckets.begin(), buckets.end(), [&](const auto& bucket) {
        return bucket.token_id == token_id && !bucket.outputs.empty();
      });
    }

    return it == buckets.end() ? nullptr : &it->outputs;
  }
}
//----------------------------------------------------------------------------------------------------
// This returns a handwavy estimation of how much two outputs are related
// If they're from the same tx, then they're fully related. From close block
// heights, they're kinda related. The actual values don't matter, just
// their ordering, but it could become more murky if we add scores later.
float wallet2::get_output_relatedness(const transfer_details &td0, const transfer_details &td1) const
{
  int dh;

  // expensive test, and same tx will fall onto the same block height below
  if (td0.m_txid == td1.m_txid)
    return 1.0f;

  // same block height -> possibly tx burst, or same tx (since above is disabled)
  dh = td0.m_block_height > td1.m_block_height ? td0.m_block_height - td1.m_block_height : td1.m_block_height - td0.m_block_height;
  if (dh == 0)
    return 0.9f;

  // adjacent blocks -> possibly tx burst
  if (dh == 1)
    return 0.8f;

  // could extract the payment id, and compare them, but this is a bit expensive too

  // similar block heights
  if (dh < 10)
    return 0.2f;

  // don't think these are particularly related
  return 0.0f;
}
//----------------------------------------------------------------------------------------------------
size_t wallet2::pop_best_value_from(const transfer_container &transfers, std::vector<size_t> &unused_indices, const std::vector<size_t>& selected_transfers, bool smallest) const
{
  std::vector<size_t> candidates;
  float best_relatedness = 1.0f;
  for (size_t n = 0; n < unused_indices.size(); ++n)
  {
    const transfer_details &candidate = transfers[unused_indices[n]];
    float relatedness = 0.0f;
    for (std::vector<size_t>::const_iterator i = selected_transfers.begin(); i != selected_transfers.end(); ++i)
    {
      float r = get_output_relatedness(candidate, transfers[*i]);
      if (r > relatedness)
      {
        relatedness = r;
        if (relatedness == 1.0f)
          break;
      }
    }

    if (relatedness < best_relatedness)
    {
      best_relatedness = relatedness;
      candidates.clear();
    }

    if (relatedness == best_relatedness)
      candidates.push_back(n);
  }

  // we have all the least related outputs in candidates, so we can pick either
  // the smallest, or a random one, depending on request
  size_t idx;
  if (smallest)
  {
    idx = 0;
    for (size_t n = 0; n < candidates.size(); ++n)
    {
      const transfer_details &td = transfers[unused_indices[candidates[n]]];
      if (td.amount() < transfers[unused_indices[candidates[idx]]].amount())
        idx = n;
    }
  }
  else
  {
    idx = crypto::rand_idx(candidates.size());
  }
  return pop_index (unused_indices, candidates[idx]);
}
//----------------------------------------------------------------------------------------------------
size_t wallet2::pop_best_value(std::vector<size_t> &unused_indices, const std::vector<size_t>& selected_transfers, bool smallest) const
{
  return pop_best_value_from(m_transfers, unused_indices, selected_transfers, smallest);
}
//----------------------------------------------------------------------------------------------------
// Select random input sources for transaction.
// returns:
//    direct return: amount of money found
//    modified reference: selected_transfers, a list of iterators/indices of input sources
uint64_t wallet2::select_transfers(uint64_t needed_money, std::vector<size_t> unused_transfers_indices, std::vector<size_t>& selected_transfers) const
{
  uint64_t found_money = 0;
  selected_transfers.reserve(unused_transfers_indices.size());
  while (found_money < needed_money && !unused_transfers_indices.empty())
  {
    size_t idx = pop_best_value(unused_transfers_indices, selected_transfers);

    const transfer_container::const_iterator it = m_transfers.begin() + idx;
    selected_transfers.push_back(idx);
    found_money += it->amount();
  }

  return found_money;
}
//----------------------------------------------------------------------------------------------------
void wallet2::add_unconfirmed_tx(const cryptonote::transaction& tx, uint64_t amount_in, const std::vector<cryptonote::tx_destination_entry> &dests, const crypto::hash &payment_id, uint64_t change_amount, uint32_t subaddr_account, const std::set<uint32_t>& subaddr_indices)
{
  unconfirmed_transfer_details& utd = m_unconfirmed_txs[cryptonote::get_transaction_hash(tx)];
  utd.m_amount_in = amount_in;
  utd.m_amount_out = 0;
  for (const auto &d: dests)
  {
    if (!d.is_zyphora())
      utd.m_amount_out += d.amount;
  }
  utd.m_amount_out += change_amount; // dests does not contain change
  utd.m_change = change_amount;
  utd.m_sent_time = time(NULL);
  utd.m_tx = (const cryptonote::transaction_prefix&)tx;
  utd.m_dests = dests;
  utd.m_payment_id = payment_id;
  utd.m_state = wallet2::unconfirmed_transfer_details::pending;
  utd.m_timestamp = time(NULL);
  utd.m_subaddr_account = subaddr_account;
  utd.m_subaddr_indices = subaddr_indices;
  utd.m_pay_type = wallet::pay_type_from_tx(tx);
  for (const auto &in: tx.vin)
  {
    if (const auto* txin = std::get_if<cryptonote::txin_to_key>(&in))
      utd.m_rings.push_back(std::make_pair(txin->k_image, txin->key_offsets));
    else if (const auto* zy_in = std::get_if<cryptonote::txin_zy_input>(&in))
      utd.m_rings.push_back(std::make_pair(zy_in->k_image, zy_in->key_offsets));
  }
}

//----------------------------------------------------------------------------------------------------
crypto::hash wallet2::get_payment_id(const pending_tx &ptx) const
{
  std::vector<tx_extra_field> tx_extra_fields;
  parse_tx_extra(ptx.tx.extra, tx_extra_fields); // ok if partially parsed
  tx_extra_nonce extra_nonce;
  crypto::hash payment_id = null_hash;
  if (find_tx_extra_field_by_type(tx_extra_fields, extra_nonce))
  {
    crypto::hash8 payment_id8 = null_hash8;
    if(get_encrypted_payment_id_from_tx_extra_nonce(extra_nonce.nonce, payment_id8))
    {
      if (ptx.dests.empty())
      {
        MWARNING("Encrypted payment id found, but no destinations public key, cannot decrypt");
        return crypto::null_hash;
      }
      if (m_account.get_device().decrypt_payment_id(payment_id8, ptx.dests[0].addr.m_view_public_key, ptx.tx_key))
      {
        memcpy(payment_id.data, payment_id8.data, 8);
      }
    }
    else if (!get_payment_id_from_tx_extra_nonce(extra_nonce.nonce, payment_id))
    {
      payment_id = crypto::null_hash;
    }
  }
  return payment_id;
}
//----------------------------------------------------------------------------------------------------
// take a pending tx and actually send it to the daemon
void wallet2::commit_tx(pending_tx& ptx, bool flash)
{
  if(m_light_wallet)
  {
    light_rpc::SUBMIT_RAW_TX::request oreq{};
    light_rpc::SUBMIT_RAW_TX::response ores{};
    oreq.address = get_account().get_public_address_str(m_nettype);
    oreq.view_key = tools::type_to_hex(get_account().get_keys().m_view_secret_key);
    oreq.tx = oxenc::to_hex(tx_to_blob(ptx.tx));
    oreq.flash = flash;
    bool r = invoke_http<light_rpc::SUBMIT_RAW_TX>(oreq, ores);
    THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "submit_raw_tx");
    // MyMonero and OpenMonero use different status strings
    THROW_WALLET_EXCEPTION_IF(ores.status != "OK" && ores.status != "success" , error::tx_rejected, ptx.tx, get_rpc_status(ores.status), ores.error);
  }
  else
  {
    // Normal submit
    nlohmann::json send_transaction_params{
      {"tx_as_hex", oxenc::to_hex(tx_to_blob(ptx.tx))},
      {"do_not_relay", false},
      {"flash", flash},

    };
    auto daemon_send_resp = m_http_client.json_rpc("send_raw_transaction", send_transaction_params);
    THROW_WALLET_EXCEPTION_IF(daemon_send_resp["status"].get<std::string_view>() == rpc::STATUS_BUSY, error::daemon_busy, "sendrawtransaction");
    if (flash)
      THROW_WALLET_EXCEPTION_IF(daemon_send_resp["status"].get<std::string_view>() != rpc::STATUS_OK, error::tx_flash_rejected, ptx.tx, get_rpc_status(daemon_send_resp["status"]), daemon_send_resp["reason"].is_string() ? daemon_send_resp["reason"].get<std::string>() : "Daemon provided no reason");
    else
      THROW_WALLET_EXCEPTION_IF(daemon_send_resp["status"].get<std::string_view>() != rpc::STATUS_OK, error::tx_rejected, ptx.tx, get_rpc_status(daemon_send_resp["status"]), daemon_send_resp["reason"].is_string() ? daemon_send_resp["reason"].get<std::string>() : "Daemon provided no reason");
    // sanity checks
    for (size_t idx: ptx.selected_transfers)
    {
      THROW_WALLET_EXCEPTION_IF(idx >= m_transfers.size(), error::wallet_internal_error,
          "Bad output index in selected transfers: " + boost::lexical_cast<std::string>(idx));
    }
  }
  crypto::hash txid;

  txid = get_transaction_hash(ptx.tx);
  crypto::hash payment_id = crypto::null_hash;
  std::vector<cryptonote::tx_destination_entry> dests;
  uint64_t amount_in = 0;
  if (store_tx_info())
  {
    payment_id = get_payment_id(ptx);
    dests = ptx.dests;
    for(size_t idx: ptx.selected_transfers)
    {
      if (!m_transfers[idx].is_zyphora())
        amount_in += m_transfers[idx].amount();
    }
  }
  add_unconfirmed_tx(ptx.tx, amount_in, dests, payment_id, ptx.change_dts.amount, ptx.construction_data.subaddr_account, ptx.construction_data.subaddr_indices);
  if (store_tx_info() && ptx.tx_key != crypto::null_skey)
  {
    m_tx_keys.insert(std::make_pair(txid, ptx.tx_key));
    m_additional_tx_keys.insert(std::make_pair(txid, ptx.additional_tx_keys));
  }

  LOG_PRINT_L2("transaction " << txid << " generated ok and sent to daemon, key_images: [" << ptx.key_images << "]");

  for(size_t idx: ptx.selected_transfers)
  {
    set_spent(idx, 0);
  }

  // tx generated, get rid of used k values
  for (size_t idx: ptx.selected_transfers)
    memwipe(m_transfers[idx].m_multisig_k.data(), m_transfers[idx].m_multisig_k.size() * sizeof(m_transfers[idx].m_multisig_k[0]));

  //fee includes dust if dust policy specified it.
  LOG_PRINT_L1("Transaction successfully " << (flash ? "flashed. " : "sent. ") << txid
            << "\nCommission: " << print_money(ptx.fee) << " (dust sent to dust addr: " << print_money((ptx.dust_added_to_fee ? 0 : ptx.dust)) << ")"
            << "\nBalance: " << print_money(balance(ptx.construction_data.subaddr_account, false))
            << "\nUnlocked: " << print_money(unlocked_balance(ptx.construction_data.subaddr_account, false,NULL,NULL))
            << "\nPlease, wait for confirmation for your balance to be unlocked.");
}

void wallet2::commit_tx(std::vector<pending_tx>& ptx_vector, bool flash)
{
  for (auto & ptx : ptx_vector)
  {
    commit_tx(ptx, flash);
  }
}
//----------------------------------------------------------------------------------------------------
bool wallet2::save_tx(const std::vector<pending_tx>& ptx_vector, const fs::path& filename) const
{
  LOG_PRINT_L0("saving " << ptx_vector.size() << " transactions");
  std::string ciphertext = dump_tx_to_str(ptx_vector);
  if (ciphertext.empty())
    return false;
  return tools::dump_file(filename, ciphertext);
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::dump_tx_to_str(const std::vector<pending_tx> &ptx_vector) const
{
  LOG_PRINT_L0("saving " << ptx_vector.size() << " transactions");
  unsigned_tx_set txs;
  for (auto &tx: ptx_vector)
  {
    // Short payment id is encrypted with tx_key.
    // Since sign_tx() generates new tx_keys and encrypts the payment id, we need to save the decrypted payment ID
    // Save tx construction_data to unsigned_tx_set
    txs.txes.push_back(get_construction_data_with_decrypted_short_payment_id(tx, m_account.get_device()));
  }

  txs.transfers = export_outputs();
  // save as binary
  std::ostringstream oss;
  boost::archive::portable_binary_oarchive ar(oss);
  try
  {
    ar << txs;
  }
  catch (...)
  {
    return std::string();
  }
  LOG_PRINT_L2("Saving unsigned tx data: " << oss.str());
  std::string ciphertext = encrypt_with_view_secret_key(oss.str());
  return std::string(UNSIGNED_TX_PREFIX) + ciphertext;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::load_unsigned_tx(const fs::path& unsigned_filename, unsigned_tx_set& exported_txs) const
{
  if (std::error_code ec; !fs::exists(unsigned_filename, ec))
  {
    LOG_PRINT_L0("File " << unsigned_filename << " does not exist: " << ec.message());
    return false;
  }

  std::string s;
  if (!tools::slurp_file(unsigned_filename, s))
  {
    LOG_PRINT_L0("Failed to load from " << unsigned_filename);
    return false;
  }

  return parse_unsigned_tx_from_str(s, exported_txs);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::parse_unsigned_tx_from_str(std::string_view s, unsigned_tx_set &exported_txs) const
{
  if (!tools::starts_with(s, UNSIGNED_TX_PREFIX_NOVER))
  {
    LOG_PRINT_L0("Bad magic from unsigned tx");
    return false;
  }
  s.remove_prefix(UNSIGNED_TX_PREFIX_NOVER.size());
  const char version = s[0];
  s = s.substr(1);
  if (version == '\003')
  {
    try
    {
      std::stringstream iss;
      iss << s;
      boost::archive::portable_binary_iarchive ar(iss);
      ar >> exported_txs;
    }
    catch (...)
    {
      LOG_PRINT_L0("Failed to parse data from unsigned tx");
      return false;
    }
  }
  else if (version == '\004')
  {
    try
    {
      std::stringstream iss;
      iss << decrypt_with_view_secret_key(s).view();
      try
      {
        boost::archive::portable_binary_iarchive ar(iss);
        ar >> exported_txs;
      }
      catch (...)
      {
        LOG_PRINT_L0("Failed to parse data from unsigned tx");
        return false;
      }
    }
    catch (const std::exception &e)
    {
      LOG_PRINT_L0("Failed to decrypt unsigned tx: " << e.what());
      return false;
    }
  }
  else
  {
    LOG_PRINT_L0("Unsupported version in unsigned tx");
    return false;
  }
  LOG_PRINT_L1("Loaded tx unsigned data from binary: " << exported_txs.txes.size() << " transactions");

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::sign_tx(const fs::path& unsigned_filename, const fs::path& signed_filename, std::vector<wallet2::pending_tx>& txs, std::function<bool(const unsigned_tx_set&)> accept_func, bool export_raw)
{
  unsigned_tx_set exported_txs;
  if(!load_unsigned_tx(unsigned_filename, exported_txs))
    return false;

  if (accept_func && !accept_func(exported_txs))
  {
    LOG_PRINT_L1("Transactions rejected by callback");
    return false;
  }
  return sign_tx(exported_txs, signed_filename, txs, export_raw);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::sign_tx(unsigned_tx_set &exported_txs, std::vector<wallet2::pending_tx> &txs, signed_tx_set &signed_txes)
{
  import_outputs(exported_txs.transfers);

  // sign the transactions
  for (size_t n = 0; n < exported_txs.txes.size(); ++n)
  {
    auto& sd = exported_txs.txes[n];
    THROW_WALLET_EXCEPTION_IF(sd.sources.empty(), error::wallet_internal_error, "Empty sources");
    {
      // refuse a token operation that does not match the transaction type,
      // on every signing path, whatever the caller's prompt showed.
      token_operation_details token_op;
      std::string token_op_error;
      THROW_WALLET_EXCEPTION_IF(!get_token_operation_details(sd, token_op, token_op_error), error::wallet_internal_error,
          "Refusing to sign: " + token_op_error);
    }
    LOG_PRINT_L1(" " << (n+1) << ": " << sd.sources.size() << " inputs, ring size " << sd.sources[0].outputs.size());
    signed_txes.ptx.push_back(pending_tx());
    tools::wallet2::pending_tx &ptx = signed_txes.ptx.back();
    rct::RCTConfig rct_config = sd.rct_config;
    crypto::secret_key tx_key;
    std::vector<crypto::secret_key> additional_tx_keys;
    rct::multisig_out msout;

    beldex_construct_tx_params tx_params;
    tx_params.nettype = m_nettype;
    tx_params.hf_version = sd.hf_version;
    tx_params.tx_type    = sd.tx_type;
    bool r = cryptonote::construct_tx_and_get_tx_key(m_account.get_keys(), m_subaddresses, sd.sources, sd.splitted_dsts, sd.change_dts, sd.extra, ptx.tx, sd.unlock_time, tx_key, additional_tx_keys, rct_config, m_multisig ? &msout : NULL, tx_params);
    THROW_WALLET_EXCEPTION_IF(!r, error::tx_not_constructed, sd.sources, sd.splitted_dsts, sd.unlock_time, m_nettype);
    // we don't test tx size, because we don't know the current limit, due to not having a blockchain,
    // and it's a bit pointless to fail there anyway, since it'd be a (good) guess only. We sign anyway,
    // and if we really go over limit, the daemon will reject when it gets submitted. Chances are it's
    // OK anyway since it was generated in the first place, and rerolling should be within a few bytes.

    // normally, the tx keys are saved in commit_tx, when the tx is actually sent to the daemon.
    // we can't do that here since the tx will be sent from the compromised wallet, which we don't want
    // to see that info, so we save it here
    if (store_tx_info() && tx_key != crypto::null_skey)
    {
      const crypto::hash txid = get_transaction_hash(ptx.tx);
      m_tx_keys.insert(std::make_pair(txid, tx_key));
      m_additional_tx_keys.insert(std::make_pair(txid, additional_tx_keys));
    }

    std::ostringstream key_images;
    bool all_known_txin_type = std::all_of(ptx.tx.vin.begin(), ptx.tx.vin.end(), [&](const txin_v& s_e) -> bool
    {
      if (const auto* in = std::get_if<txin_to_key>(&s_e))
      {
        key_images << in->k_image << ' ';
        return true;
      }
      if (const auto* in_zy = std::get_if<txin_zy_input>(&s_e))
      {
        key_images << in_zy->k_image << ' ';
        return true;
      }
      return false;
    });
    THROW_WALLET_EXCEPTION_IF(!all_known_txin_type, error::unexpected_txin_type, ptx.tx);

    ptx.key_images = key_images.str();
    ptx.fee = 0;
    for (const auto &i: sd.sources) ptx.fee += i.amount;
    for (const auto &i: sd.splitted_dsts) ptx.fee -= i.amount;
    ptx.dust = 0;
    ptx.dust_added_to_fee = false;
    ptx.change_dts = sd.change_dts;
    ptx.selected_transfers = sd.selected_transfers;
    ptx.tx_key = rct::rct2sk(rct::identity()); // don't send it back to the untrusted view wallet
    ptx.dests = sd.dests;
    ptx.construction_data = sd;

    txs.push_back(ptx);

    // add tx keys only to ptx
    txs.back().tx_key = tx_key;
    txs.back().additional_tx_keys = additional_tx_keys;
  }

  // add key image mapping for these txes
  const account_keys &keys = get_account().get_keys();
  hw::device &hwdev = m_account.get_device();
  for (size_t n = 0; n < exported_txs.txes.size(); ++n)
  {
    const cryptonote::transaction &tx = signed_txes.ptx[n].tx;

    crypto::key_derivation derivation;
    std::vector<crypto::key_derivation> additional_derivations;

    // Take the tx public keys from the transaction we just built, exactly as a
    // scanning wallet would. They are not always secret*G: a native payment to
    // a single subaddress uses R = s*D, and an additional key for a subaddress
    // output is s_i*D_i (see construct_tx_with_tx_key). Recomputing them as
    // secret*G made the wallet miss its own outputs in those transactions, so
    // the ownership comparison below refused to sign valid transfers.
    const crypto::public_key tx_pub_key = cryptonote::get_tx_pub_key_from_extra(tx);
    THROW_WALLET_EXCEPTION_IF(tx_pub_key == crypto::null_pkey, error::wallet_internal_error,
        "The constructed transaction has no tx public key");
    const std::vector<crypto::public_key> additional_tx_pub_keys = cryptonote::get_additional_tx_pub_keys_from_extra(tx);

    // compute derivations
    hwdev.set_mode(hw::device::mode::TRANSACTION_PARSE);
    if (!hwdev.generate_key_derivation(tx_pub_key, keys.m_view_secret_key, derivation))
    {
      MWARNING("Failed to generate key derivation from tx pubkey in " << cryptonote::get_transaction_hash(tx) << ", skipping");
      static_assert(sizeof(derivation) == sizeof(rct::key), "Mismatched sizes of key_derivation and rct::key");
      memcpy(&derivation, rct::identity().bytes, sizeof(derivation));
    }
    for (size_t i = 0; i < additional_tx_pub_keys.size(); ++i)
    {
      additional_derivations.push_back({});
      if (!hwdev.generate_key_derivation(additional_tx_pub_keys[i], keys.m_view_secret_key, additional_derivations.back()))
      {
        MWARNING("Failed to generate key derivation from additional tx pubkey in " << cryptonote::get_transaction_hash(tx) << ", skipping");
        memcpy(&additional_derivations.back(), rct::identity().bytes, sizeof(crypto::key_derivation));
      }
    }

    // independently verify, with THIS wallet's own keys, that the outputs
    // which actually return to us are exactly the ones the preparing (possibly
    // compromised) wallet claims are ours -- matched by IDENTITY, not by count.
    // is_out_to_acc_precomp re-derives each output's one-time key and, when it
    // is ours, reports which subaddress it pays. We require the multiset of
    // (account, subaddress, is_token, token_id) that cryptographically come back
    // to us to equal the multiset the construction data marks as ours, then
    // refuse to sign on any mismatch.
    //   - Matching by identity (not count) stops an output falsely claimed as
    //     change from being balanced by an unrelated owned output (self-payment).
    //   - is_token distinguishes native (txout_to_key) from token (tx_out_zyphora)
    //     outputs, rejecting a native-vs-token swap at the same subaddress.
    //   - token_id is the exact asset, un-blinded from the token output with the
    //     same derivation that proved ownership, rejecting a token-A-claimed /
    //     token-B-built swap. An undecodable token output keeps a null token_id
    //     but still carries is_token=true, so it cannot pose as native change.
    const wallet::tx_construction_data &sd_n = exported_txs.txes[n];
    const auto tid_key = [](const crypto::token_id &t) { return std::string(t.data, sizeof(t.data)); };
    std::vector<std::tuple<uint32_t, uint32_t, bool, std::string>> claimed_owned, actual_owned;
    for (const auto &d : sd_n.splitted_dsts)
      if (auto idx = get_subaddress_index(d.addr))
        claimed_owned.emplace_back(idx->major, idx->minor, d.token_id != crypto::null_tid, tid_key(d.token_id));

    for (size_t i = 0; i < tx.vout.size(); ++i)
    {
      const bool is_token_out = std::holds_alternative<cryptonote::tx_out_zyphora>(tx.vout[i].target);
      if (!std::holds_alternative<cryptonote::txout_to_key>(tx.vout[i].target) && !is_token_out)
        continue;
      crypto::public_key out_key;
      if (is_token_out)
        out_key = var::get<cryptonote::tx_out_zyphora>(tx.vout[i].target).stealth_address;
      else
        out_key = var::get<cryptonote::txout_to_key>(tx.vout[i].target).key;
      // if this output is back to this wallet, we can calculate its key image already
      auto recv_info = is_out_to_acc_precomp(m_subaddresses, out_key, derivation, additional_derivations, i, hwdev);
      if (!recv_info)
        continue;
      // Recover the ASSET this owned output actually carries: native -> null_tid,
      // token -> un-blind with the ownership derivation. An undecodable token
      // output keeps null_tid and so cannot match a real claimed token.
      crypto::token_id out_tid = crypto::null_tid;
      if (is_token_out)
      {
        const auto &zout = var::get<cryptonote::tx_out_zyphora>(tx.vout[i].target);
        uint64_t dec_amount = 0; rct::key dec_amount_mask{}, dec_token_mask{};
        if (!decode_zyphora_output(keys, zout, recv_info->derivation, i, dec_amount, out_tid, dec_amount_mask, dec_token_mask))
          out_tid = crypto::null_tid;
      }
      actual_owned.emplace_back(recv_info->index.major, recv_info->index.minor, is_token_out, tid_key(out_tid));
      crypto::key_image ki;
      cryptonote::keypair in_ephemeral;
      if (generate_key_image_helper(keys, m_subaddresses, out_key, tx_pub_key, additional_tx_pub_keys, i, in_ephemeral, ki, hwdev))
        signed_txes.tx_key_images[out_key] = ki;
      else
        MERROR("Failed to calculate key image");
    }

    std::sort(claimed_owned.begin(), claimed_owned.end());
    std::sort(actual_owned.begin(), actual_owned.end());
    THROW_WALLET_EXCEPTION_IF(claimed_owned != actual_owned, error::wallet_internal_error,
        "Refusing to sign: the outputs that actually return to this wallet (verified with our own key derivation) "
        "do not match the outputs the preparing wallet claims are ours. A payment to a third party may be disguised "
        "as your change.");
  }

  // add key images
  signed_txes.key_images.resize(m_transfers.size());
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    if (!m_transfers[i].m_key_image_known || m_transfers[i].m_key_image_partial)
      LOG_PRINT_L0("WARNING: key image not known in signing wallet at index " << i);
    signed_txes.key_images[i] = m_transfers[i].m_key_image;
  }

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::sign_tx(unsigned_tx_set& exported_txs, const fs::path& signed_filename, std::vector<wallet2::pending_tx>& txs, bool export_raw)
{
  // sign the transactions
  signed_tx_set signed_txes;
  std::string ciphertext = sign_tx_dump_to_str(exported_txs, txs, signed_txes);
  if (ciphertext.empty())
  {
    LOG_PRINT_L0("Failed to sign unsigned_tx_set");
    return false;
  }

  if (!tools::dump_file(signed_filename, ciphertext))
  {
    LOG_PRINT_L0("Failed to save file to " << signed_filename);
    return false;
  }
  // export signed raw tx without encryption
  if (export_raw)
  {
    for (size_t i = 0; i < signed_txes.ptx.size(); ++i)
    {
      std::string tx_as_hex = oxenc::to_hex(tx_to_blob(signed_txes.ptx[i].tx));
      fs::path raw_filename = signed_filename;
      raw_filename += "_raw";
      if (signed_txes.ptx.size() > 1) raw_filename += "_" + std::to_string(i);
      if (!tools::dump_file(raw_filename, tx_as_hex))
      {
        LOG_PRINT_L0("Failed to save file to " << raw_filename);
        return false;
      }
    }
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::sign_tx_dump_to_str(unsigned_tx_set &exported_txs, std::vector<wallet2::pending_tx> &ptx, signed_tx_set &signed_txes)
{
  // sign the transactions
  bool r = sign_tx(exported_txs, ptx, signed_txes);
  if (!r)
  {
    LOG_PRINT_L0("Failed to sign unsigned_tx_set");
    return std::string();
  }

  // save as binary
  std::ostringstream oss;
  boost::archive::portable_binary_oarchive ar(oss);
  try
  {
    ar << signed_txes;
  }
  catch(...)
  {
    return std::string();
  }
  LOG_PRINT_L3("Saving signed tx data (with encryption): " << oss.str());
  std::string ciphertext = encrypt_with_view_secret_key(oss.str());
  return std::string(SIGNED_TX_PREFIX) + ciphertext;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::load_tx(const fs::path& signed_filename, std::vector<tools::wallet2::pending_tx>& ptx, std::function<bool(const signed_tx_set&)> accept_func)
{
  if (std::error_code ec; !fs::exists(signed_filename, ec))
  {
    LOG_PRINT_L0("File " << signed_filename << " does not exist: " << ec);
    return false;
  }

  std::string s;
  if (!tools::slurp_file(signed_filename, s))
  {
    LOG_PRINT_L0("Failed to load from " << signed_filename);
    return false;
  }

  return parse_tx_from_str(s, ptx, accept_func);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::parse_tx_from_str(std::string_view s, std::vector<tools::wallet2::pending_tx> &ptx, std::function<bool(const signed_tx_set &)> accept_func)
{

  if (!tools::starts_with(s, SIGNED_TX_PREFIX_NOVER))
  {
    LOG_PRINT_L0("Bad magic from signed transaction");
    return false;
  }
  s.remove_prefix(SIGNED_TX_PREFIX_NOVER.size());
  const char version = s[0];
  s.remove_prefix(1);
  signed_tx_set signed_txs;
  if (version == '\003')
  {
    try
    {
      std::stringstream iss;
      iss << s;
      boost::archive::portable_binary_iarchive ar(iss);
      ar >> signed_txs;
    }
    catch (...)
    {
      LOG_PRINT_L0("Failed to parse data from signed transaction");
      return false;
    }
  }
  else if (version == '\004')
  {
    try
    {
      std::stringstream iss;
      iss << decrypt_with_view_secret_key(s).view();
      try
      {
        boost::archive::portable_binary_iarchive ar(iss);
        ar >> signed_txs;
      }
      catch (...)
      {
        LOG_PRINT_L0("Failed to parse decrypted data from signed transaction");
        return false;
      }
    }
    catch (const std::exception &e)
    {
      LOG_PRINT_L0("Failed to decrypt signed transaction: " << e.what());
      return false;
    }
  }
  else
  {
    LOG_PRINT_L0("Unsupported version in signed transaction");
    return false;
  }
  LOG_PRINT_L0("Loaded signed tx data from binary: " << signed_txs.ptx.size() << " transactions");
  for (auto &c_ptx: signed_txs.ptx) LOG_PRINT_L0(cryptonote::obj_to_json_str(c_ptx.tx));

  if (accept_func && !accept_func(signed_txs))
  {
    LOG_PRINT_L1("Transactions rejected by callback");
    return false;
  }

  // import key images
  bool r = import_key_images(signed_txs.key_images);
  if (!r) return false;

  // remember key images for this tx, for when we get those txes from the blockchain
  for (const auto &e: signed_txs.tx_key_images)
    m_cold_key_images.insert(e);

  ptx = signed_txs.ptx;

  return true;
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::save_multisig_tx(multisig_tx_set txs)
{
  LOG_PRINT_L0("saving " << txs.m_ptx.size() << " multisig transactions");

  // txes generated, get rid of used k values
  for (size_t n = 0; n < txs.m_ptx.size(); ++n)
    for (size_t idx: txs.m_ptx[n].construction_data.selected_transfers)
      memwipe(m_transfers[idx].m_multisig_k.data(), m_transfers[idx].m_multisig_k.size() * sizeof(m_transfers[idx].m_multisig_k[0]));

  // zero out some data we don't want to share
  for (auto &ptx: txs.m_ptx)
  {
    for (auto &e: ptx.construction_data.sources)
      memwipe(&e.multisig_kLRki.k, sizeof(e.multisig_kLRki.k));
  }

  for (auto &ptx: txs.m_ptx)
  {
    // Get decrypted payment id from pending_tx
    ptx.construction_data = get_construction_data_with_decrypted_short_payment_id(ptx, m_account.get_device());
  }

  // save as binary
  std::ostringstream oss;
  boost::archive::portable_binary_oarchive ar(oss);
  try
  {
    ar << txs;
  }
  catch (...)
  {
    return std::string();
  }
  LOG_PRINT_L2("Saving multisig unsigned tx data: " << oss.str());
  std::string ciphertext = encrypt_with_view_secret_key(oss.str());
  return std::string(MULTISIG_UNSIGNED_TX_PREFIX) + ciphertext;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::save_multisig_tx(const multisig_tx_set& txs, const fs::path& filename)
{
  std::string ciphertext = save_multisig_tx(txs);
  if (ciphertext.empty())
    return false;
  return tools::dump_file(filename, ciphertext);
}
//----------------------------------------------------------------------------------------------------
wallet2::multisig_tx_set wallet2::make_multisig_tx_set(const std::vector<pending_tx>& ptx_vector) const
{
  multisig_tx_set txs;
  txs.m_ptx = ptx_vector;

  for (const auto &msk: get_account().get_multisig_keys())
  {
    crypto::public_key pkey = get_multisig_signing_public_key(msk);
    for (auto &ptx: txs.m_ptx) for (auto &sig: ptx.multisig_sigs) sig.signing_keys.insert(pkey);
  }

  txs.m_signers.insert(get_multisig_signer_public_key());
  return txs;
}

std::string wallet2::save_multisig_tx(const std::vector<pending_tx>& ptx_vector)
{
  return save_multisig_tx(make_multisig_tx_set(ptx_vector));
}
//----------------------------------------------------------------------------------------------------
bool wallet2::save_multisig_tx(const std::vector<pending_tx>& ptx_vector, const fs::path& filename)
{
  std::string ciphertext = save_multisig_tx(ptx_vector);
  if (ciphertext.empty())
    return false;
  return tools::dump_file(filename, ciphertext);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::parse_multisig_tx_from_str(std::string_view multisig_tx_st, multisig_tx_set &exported_txs) const
{
  if (!tools::starts_with(multisig_tx_st, MULTISIG_UNSIGNED_TX_PREFIX))
  {
    LOG_PRINT_L0("Bad magic from multisig tx data");
    return false;
  }
  std::stringstream iss;
  try
  {
    iss << decrypt_with_view_secret_key(multisig_tx_st.substr(MULTISIG_UNSIGNED_TX_PREFIX.size())).view();
  }
  catch (const std::exception &e)
  {
    LOG_PRINT_L0("Failed to decrypt multisig tx data: " << e.what());
    return false;
  }
  try
  {
    boost::archive::portable_binary_iarchive ar(iss);
    ar >> exported_txs;
  }
  catch (...)
  {
    LOG_PRINT_L0("Failed to parse multisig tx data");
    return false;
  }

  // sanity checks
  for (const auto &ptx: exported_txs.m_ptx)
  {
    CHECK_AND_ASSERT_MES(ptx.selected_transfers.size() == ptx.tx.vin.size(), false, "Mismatched selected_transfers/vin sizes");
    for (size_t idx: ptx.selected_transfers)
      CHECK_AND_ASSERT_MES(idx < m_transfers.size(), false, "Transfer index out of range");
    CHECK_AND_ASSERT_MES(ptx.construction_data.selected_transfers.size() == ptx.tx.vin.size(), false, "Mismatched cd selected_transfers/vin sizes");
    for (size_t idx: ptx.construction_data.selected_transfers)
      CHECK_AND_ASSERT_MES(idx < m_transfers.size(), false, "Transfer index out of range");
    CHECK_AND_ASSERT_MES(ptx.construction_data.sources.size() == ptx.tx.vin.size(), false, "Mismatched sources/vin sizes");
  }

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::load_multisig_tx(cryptonote::blobdata s, multisig_tx_set &exported_txs, std::function<bool(const multisig_tx_set&)> accept_func)
{
  if(!parse_multisig_tx_from_str(s, exported_txs))
  {
    LOG_PRINT_L0("Failed to parse multisig transaction from string");
    return false;
  }

  LOG_PRINT_L1("Loaded multisig tx unsigned data from binary: " << exported_txs.m_ptx.size() << " transactions");
  for (auto &ptx: exported_txs.m_ptx) LOG_PRINT_L0(cryptonote::obj_to_json_str(ptx.tx));

  if (accept_func && !accept_func(exported_txs))
  {
    LOG_PRINT_L1("Transactions rejected by callback");
    return false;
  }

  const bool is_signed = exported_txs.m_signers.size() >= m_multisig_threshold;
  if (is_signed)
  {
    for (const auto &ptx: exported_txs.m_ptx)
    {
      const crypto::hash txid = get_transaction_hash(ptx.tx);
      if (store_tx_info())
      {
        m_tx_keys.insert(std::make_pair(txid, ptx.tx_key));
        m_additional_tx_keys.insert(std::make_pair(txid, ptx.additional_tx_keys));
      }
    }
  }

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::load_multisig_tx_from_file(const fs::path& filename, multisig_tx_set& exported_txs, std::function<bool(const multisig_tx_set&)> accept_func)
{
  if (std::error_code ec; !fs::exists(filename, ec))
  {
    LOG_PRINT_L0("File " << filename << " does not exist: " << ec.message());
    return false;
  }

  std::string s;
  if (!tools::slurp_file(filename, s))
  {
    LOG_PRINT_L0("Failed to load from " << filename);
    return false;
  }

  if (!load_multisig_tx(s, exported_txs, accept_func))
  {
    LOG_PRINT_L0("Failed to parse multisig tx data from " << filename);
    return false;
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::sign_multisig_tx(multisig_tx_set &exported_txs, std::vector<crypto::hash> &txids)
{
  THROW_WALLET_EXCEPTION_IF(exported_txs.m_ptx.empty(), error::wallet_internal_error, "No tx found");

  const crypto::public_key local_signer = get_multisig_signer_public_key();

  THROW_WALLET_EXCEPTION_IF(exported_txs.m_signers.find(local_signer) != exported_txs.m_signers.end(),
      error::wallet_internal_error, "Transaction already signed by this private key");
  THROW_WALLET_EXCEPTION_IF(exported_txs.m_signers.size() > m_multisig_threshold,
      error::wallet_internal_error, "Transaction was signed by too many signers");
  THROW_WALLET_EXCEPTION_IF(exported_txs.m_signers.size() == m_multisig_threshold,
      error::wallet_internal_error, "Transaction is already fully signed");

  txids.clear();

  // sign the transactions
  for (size_t n = 0; n < exported_txs.m_ptx.size(); ++n)
  {
    tools::wallet2::pending_tx &ptx = exported_txs.m_ptx[n];
    THROW_WALLET_EXCEPTION_IF(ptx.multisig_sigs.empty(), error::wallet_internal_error, "No signatures found in multisig tx");
    auto &sd = ptx.construction_data;
    LOG_PRINT_L1(" " << (n+1) << ": " << sd.sources.size() << " inputs, mixin " << (sd.sources[0].outputs.size()-1) <<
        ", signed by " << exported_txs.m_signers.size() << "/" << m_multisig_threshold);
    cryptonote::transaction tx;
    rct::multisig_out msout = ptx.multisig_sigs.front().msout;
    auto sources = sd.sources;

    beldex_construct_tx_params tx_params;
    tx_params.nettype = m_nettype;
    tx_params.hf_version      = sd.hf_version;
    tx_params.tx_type         = sd.tx_type;
    rct::RCTConfig rct_config = sd.rct_config;
    bool r = cryptonote::construct_tx_with_tx_key(m_account.get_keys(), m_subaddresses, sources, sd.splitted_dsts, ptx.change_dts, sd.extra, tx, sd.unlock_time, ptx.tx_key, ptx.additional_tx_keys, rct_config, &msout, false /*shuffle_outs*/, tx_params);
    THROW_WALLET_EXCEPTION_IF(!r, error::tx_not_constructed, sd.sources, sd.splitted_dsts, sd.unlock_time, m_nettype);

    THROW_WALLET_EXCEPTION_IF(get_transaction_prefix_hash (tx) != get_transaction_prefix_hash(ptx.tx),
        error::wallet_internal_error, "Transaction prefix does not match data");

    // Tests passed, sign
    std::vector<unsigned int> indices;
    for (const auto &source: sources)
      indices.push_back(source.real_output);

    std::unordered_set<rct::key> all_used_L;
    for (const auto &sig: ptx.multisig_sigs)
    {
      for (const auto &L: sig.used_L)
      {
        THROW_WALLET_EXCEPTION_IF(!all_used_L.insert(L).second,
            error::wallet_internal_error, "Duplicate used_L found in multisig signature variants");
      }
    }

    for (auto &sig: ptx.multisig_sigs)
    {
      if (sig.ignore.find(local_signer) == sig.ignore.end())
      {
        ptx.tx.rct_signatures = sig.sigs;

        rct::keyV k;
        rct::key skey = rct::zero();
        BELDEX_DEFER {
          memwipe(k.data(), k.size() * sizeof(rct::key));
          memwipe(&skey, sizeof(skey));
        };

        k.reserve(sd.selected_transfers.size());
        for (size_t idx: sd.selected_transfers)
          k.push_back(get_multisig_k(idx, sig.used_L));

        for (const auto &msk: get_account().get_multisig_keys())
        {
          crypto::public_key pmsk = get_multisig_signing_public_key(msk);

          if (sig.signing_keys.find(pmsk) == sig.signing_keys.end())
          {
            sc_add(skey.bytes, skey.bytes, rct::sk2rct(msk).bytes);
            sig.signing_keys.insert(pmsk);
          }
        }
        THROW_WALLET_EXCEPTION_IF(!rct::signMultisig(ptx.tx.rct_signatures, indices, k, sig.msout, skey),
            error::wallet_internal_error, "Failed signing, transaction likely malformed");

        sig.sigs = ptx.tx.rct_signatures;
      }
    }

    const bool is_last = exported_txs.m_signers.size() + 1 >= m_multisig_threshold;
    if (is_last)
    {
      // when the last signature on a multisig tx is made, we select the right
      // signature to plug into the final tx
      bool found = false;
      for (const auto &sig: ptx.multisig_sigs)
      {
        if (sig.ignore.find(local_signer) == sig.ignore.end() && !keys_intersect(sig.ignore, exported_txs.m_signers))
        {
          THROW_WALLET_EXCEPTION_IF(found, error::wallet_internal_error, "More than one transaction is final");
          ptx.tx.rct_signatures = sig.sigs;
          found = true;
        }
      }
      THROW_WALLET_EXCEPTION_IF(!found, error::wallet_internal_error,
          "Final signed transaction not found: this transaction was likely made without our export data, so we cannot sign it");
      const crypto::hash txid = get_transaction_hash(ptx.tx);
      if (store_tx_info())
      {
        m_tx_keys.insert(std::make_pair(txid, ptx.tx_key));
        m_additional_tx_keys.insert(std::make_pair(txid, ptx.additional_tx_keys));
      }
      txids.push_back(txid);
    }
  }

  // txes generated, get rid of used k values
  for (size_t n = 0; n < exported_txs.m_ptx.size(); ++n)
    for (size_t idx: exported_txs.m_ptx[n].construction_data.selected_transfers)
      memwipe(m_transfers[idx].m_multisig_k.data(), m_transfers[idx].m_multisig_k.size() * sizeof(m_transfers[idx].m_multisig_k[0]));

  exported_txs.m_signers.insert(get_multisig_signer_public_key());

  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::sign_multisig_tx_to_file(multisig_tx_set& exported_txs, const fs::path& filename, std::vector<crypto::hash>& txids)
{
  bool r = sign_multisig_tx(exported_txs, txids);
  if (!r)
    return false;
  return save_multisig_tx(exported_txs, filename);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::sign_multisig_tx_from_file(const fs::path& filename, std::vector<crypto::hash> &txids, std::function<bool(const multisig_tx_set&)> accept_func)
{
  multisig_tx_set exported_txs;
  if(!load_multisig_tx_from_file(filename, exported_txs))
    return false;

  if (accept_func && !accept_func(exported_txs))
  {
    LOG_PRINT_L1("Transactions rejected by callback");
    return false;
  }
  return sign_multisig_tx_to_file(exported_txs, filename, txids);
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_fee_percent(uint32_t priority, txtype type) const
{
  static constexpr std::array<uint64_t, 4> percents{{100, 500, 2500, 12500}};

  const bool flashable = type == txtype::standard;

  if (priority == 0) // 0 means no explicit priority was given, so use the wallet default
  {
    priority = m_default_priority > 0 ? m_default_priority : (uint32_t) tx_priority_flash;
    if (priority == tx_priority_flash && !flashable)
      priority = tx_priority_unimportant; // The flash default is unusable for this tx, so fall back to unimportant
  }

  // If it's a flashable tx then we flash it for everything priority other than unimportant.
  if (flashable && priority != tx_priority_unimportant)
    priority = tx_priority_flash;

  if (priority == tx_priority_flash)
  {
    if (!flashable)
      THROW_WALLET_EXCEPTION(error::invalid_priority);

    uint64_t burn_pct = 0;

    if (use_fork_rules(hf::hf15_flash, 0))
      burn_pct = beldex::FLASH_BURN_TX_FEE_PERCENT_OLD;
    else
      THROW_WALLET_EXCEPTION(error::invalid_priority);
    return beldex::FLASH_MINER_TX_FEE_PERCENT + burn_pct;
  }

  if (priority > percents.size())
    THROW_WALLET_EXCEPTION(error::invalid_priority);

  return percents[priority-1];
}
//----------------------------------------------------------------------------------------------------
byte_and_output_fees wallet2::get_dynamic_base_fee_estimate() const
{
  byte_and_output_fees fees;
  if (m_node_rpc_proxy.get_dynamic_base_fee_estimate(FEE_ESTIMATE_GRACE_BLOCKS, fees))
    return fees;

  if(use_fork_rules(feature::PRIVACY_TOKENS))
    fees = {FEE_PER_BYTE, FEE_PER_OUTPUT_V21}; 
  else if(use_fork_rules(hf::hf17_POS))
    fees = {FEE_PER_BYTE, FEE_PER_OUTPUT_V17}; 
  else if (use_fork_rules(feature::PER_OUTPUT_FEE))
    fees = {FEE_PER_BYTE, old::FEE_PER_OUTPUT}; // v13 switches back from v12 per-byte fees, add per-output
  else
    fees = {old::FEE_PER_BYTE_V12, 0};

  LOG_PRINT_L1("Failed to query base fee, using " << print_money(fees.first) << "/byte + " << print_money(fees.second) << "/output");
  return fees;
}
//----------------------------------------------------------------------------------------------------
byte_and_output_fees wallet2::get_base_fees() const
{
  return get_dynamic_base_fee_estimate();
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_fee_quantization_mask() const
{
  if(m_light_wallet)
  {
    return 1; // TODO
  }

  uint64_t fee_quantization_mask;
  if (m_node_rpc_proxy.get_fee_quantization_mask(fee_quantization_mask))
    return fee_quantization_mask;
  return 1;
}

beldex_construct_tx_params wallet2::construct_params(hf hf_version, txtype tx_type, uint32_t priority, uint64_t extra_burn, bns::mapping_years map_years)
{
  beldex_construct_tx_params tx_params;
  tx_params.hf_version = hf_version;
  tx_params.tx_type    = tx_type;

  if (tx_type == txtype::beldex_name_system)
  {
    assert(priority != tools::tx_priority_flash);
    tx_params.burn_fixed = bns::burn_needed(hf_version, map_years);
  }
  else if (priority == tools::tx_priority_flash)
  {
    tx_params.burn_fixed   = beldex::FLASH_BURN_FIXED;
    tx_params.burn_percent = beldex::FLASH_BURN_TX_FEE_PERCENT_OLD;
  }
  if (extra_burn)
      tx_params.burn_fixed += extra_burn;

  return tx_params;
}


//----------------------------------------------------------------------------------------------------
bool wallet2::set_ring_database(fs::path filename)
{
  m_ring_database = std::move(filename);
  MINFO("ringdb path set to " << m_ring_database.u8string());
  m_ringdb.reset();
  if (!m_ring_database.empty())
  {
    try
    {
      cryptonote::block b;
      generate_genesis(b);
      m_ringdb = std::make_unique<tools::ringdb>(m_ring_database, tools::type_to_hex(get_block_hash(b)));
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to initialize ringdb: " << e.what());
      m_ring_database.clear();
      return false;
    }
  }
  return true;
}

crypto::chacha_key wallet2::get_ringdb_key()
{
  if (!m_ringdb_key)
  {
    MINFO("caching ringdb key");
    crypto::chacha_key key;
    generate_chacha_key_from_secret_keys(key);
    m_ringdb_key = key;
  }
  return *m_ringdb_key;
}

void wallet2::register_devices(){
  #ifdef DEVICE_TREZOR_READY
    hw::trezor::register_all();
  #endif
}

hw::device& wallet2::lookup_device(const std::string & device_descriptor){
  if (!m_devices_registered){
    m_devices_registered = true;
    register_devices();
  }

  return hw::get_device(device_descriptor);
}

bool wallet2::add_rings(const crypto::chacha_key &key, const cryptonote::transaction_prefix &tx)
{
  if (!m_ringdb)
    return false;
  try { return m_ringdb->add_rings(key, tx); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::add_rings(const cryptonote::transaction_prefix &tx)
{
  try { return add_rings(get_ringdb_key(), tx); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::remove_rings(const cryptonote::transaction_prefix &tx)
{
  if (!m_ringdb)
    return false;
  try { return m_ringdb->remove_rings(get_ringdb_key(), tx); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::get_ring(const crypto::chacha_key &key, const crypto::key_image &key_image, std::vector<uint64_t> &outs)
{
  if (!m_ringdb)
    return false;
  try { return m_ringdb->get_ring(key, key_image, outs); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::get_rings(const crypto::hash &txid, std::vector<std::pair<crypto::key_image, std::vector<uint64_t>>> &outs)
{
  for (auto i: m_confirmed_txs)
  {
    if (txid == i.first)
    {
      for (const auto &x: i.second.m_rings)
        outs.push_back({x.first, cryptonote::relative_output_offsets_to_absolute(x.second)});
      return true;
    }
  }
  for (auto i: m_unconfirmed_txs)
  {
    if (txid == i.first)
    {
      for (const auto &x: i.second.m_rings)
        outs.push_back({x.first, cryptonote::relative_output_offsets_to_absolute(x.second)});
      return true;
    }
  }
  return false;
}

bool wallet2::get_ring(const crypto::key_image &key_image, std::vector<uint64_t> &outs)
{
  try { return get_ring(get_ringdb_key(), key_image, outs); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::set_ring(const crypto::key_image &key_image, const std::vector<uint64_t> &outs, bool relative)
{
  if (!m_ringdb)
    return false;

  try { return m_ringdb->set_ring(get_ringdb_key(), key_image, outs, relative); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::unset_ring(const std::vector<crypto::key_image> &key_images)
{
  if (!m_ringdb)
    return false;

  try { return m_ringdb->remove_rings(get_ringdb_key(), key_images); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::unset_ring(const crypto::hash &txid)
{
  if (!m_ringdb)
    return false;

  nlohmann::json get_transactions_params{
    {"txs_hashes", {tools::type_to_hex(txid)}},
    {"data",true}
  };
  cryptonote::transaction tx;
  try {
    auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);
    crypto::hash tx_hash;
    if (!get_pruned_tx(res["txs"].front(), tx, tx_hash))
      return false;
    THROW_WALLET_EXCEPTION_IF(tx_hash != txid, error::wallet_internal_error, "Failed to get the right transaction from daemon");
  } catch (const std::exception &e) { return false; }

  try { return m_ringdb->remove_rings(get_ringdb_key(), tx); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::find_and_save_rings(bool force)
{
  if (!force && m_ring_history_saved)
    return true;
  if (!m_ringdb)
    return false;

  MDEBUG("Finding and saving rings...");

  // get payments we made
  std::vector<crypto::hash> txs_hashes;
  std::list<std::pair<crypto::hash,wallet2::confirmed_transfer_details>> payments;
  get_payments_out(payments, 0, std::numeric_limits<uint64_t>::max(), std::nullopt, std::set<uint32_t>());
  for (const auto& [txid, details]: payments)
    txs_hashes.push_back(txid);

  MDEBUG("Found " << std::to_string(txs_hashes.size()) << " transactions");

  // get those transactions from the daemon
  auto it = txs_hashes.begin();
  constexpr size_t SLICE_SIZE = 200;
  for (size_t slice = 0; slice < txs_hashes.size(); slice += SLICE_SIZE)
  {
    size_t ntxes = slice + SLICE_SIZE > txs_hashes.size() ? txs_hashes.size() - slice : SLICE_SIZE;
    nlohmann::json get_transactions_params{
      {"txs_hashes", hashes_to_hex(txs_hashes.begin() + slice, txs_hashes.begin() + slice + ntxes)},
      {"data",true}
    };
    auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);

    MDEBUG("Scanning " << res["txs"].size() << " transactions");
    for (size_t i = 0; i < res["txs"].size(); ++i, ++it)
    {
      const auto &tx_info = res["txs"][i];
      cryptonote::transaction tx;
      crypto::hash tx_hash;
      THROW_WALLET_EXCEPTION_IF(!get_pruned_tx(tx_info, tx, tx_hash), error::wallet_internal_error,
          "Failed to get transaction from daemon");
      THROW_WALLET_EXCEPTION_IF(!(tx_hash == *it), error::wallet_internal_error, "Wrong txid received");
      THROW_WALLET_EXCEPTION_IF(!add_rings(get_ringdb_key(), tx), error::wallet_internal_error, "Failed to save ring");
    }
  }

  MINFO("Found and saved rings for " << txs_hashes.size() << " transactions");
  m_ring_history_saved = true;
  return true;
}

bool wallet2::blackball_output(const std::pair<uint64_t, uint64_t> &output)
{
  if (!m_ringdb)
    return false;
  try { return m_ringdb->blackball(output); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::set_blackballed_outputs(const std::vector<std::pair<uint64_t, uint64_t>> &outputs, bool add)
{
  if (!m_ringdb)
    return false;
  try
  {
    bool ret = true;
    if (!add)
      ret &= m_ringdb->clear_blackballs();
    ret &= m_ringdb->blackball(outputs);
    return ret;
  }
  catch (const std::exception &e) { return false; }
}

bool wallet2::unblackball_output(const std::pair<uint64_t, uint64_t> &output)
{
  if (!m_ringdb)
    return false;
  try { return m_ringdb->unblackball(output); }
  catch (const std::exception &e) { return false; }
}

bool wallet2::is_output_blackballed(const std::pair<uint64_t, uint64_t> &output) const
{
  if (!m_ringdb)
    return false;
  try { return m_ringdb->blackballed(output); }
  catch (const std::exception &e) { return false; }
}

wallet2::stake_result wallet2::check_stake_allowed(const crypto::public_key& mn_key, const cryptonote::address_parse_info& addr_info, uint64_t& amount, double fraction)
{
  wallet2::stake_result result = {};
  result.status                = wallet2::stake_result_status::invalid;
  result.msg.reserve(128);

  if (addr_info.has_payment_id)
  {
    result.status = stake_result_status::payment_id_disallowed;
    result.msg    = tr("Payment IDs cannot be used in a staking transaction");
    return result;
  }

  if (addr_info.is_subaddress)
  {
    result.status = stake_result_status::subaddress_disallowed;
    result.msg    = tr("Subaddresses cannot be used in a staking transaction");
    return result;
  }

  cryptonote::account_public_address const primary_address = get_address();
  if (primary_address != addr_info.address)
  {
    result.status = stake_result_status::address_must_be_primary;
    result.msg    = tr("The specified address must be owned by this wallet and be the primary address of the wallet");
    return result;
  }

  /// check that the master node is registered
  const auto [success, response] = get_master_nodes({ tools::type_to_hex(mn_key) });
  if (!success)
  {
    result.status = stake_result_status::master_node_list_query_failed;
    result.msg    = ERR_MSG_MASTER_NODE_LIST_QUERY_FAILED;
    return result;
  }

  if (response.size() != 1)
  {
    result.status = stake_result_status::master_node_not_registered;
    result.msg    = tr("Could not find master node in master node list, please make sure it is registered first.");
    return result;
  }

  const auto hf_version = m_node_rpc_proxy.get_hardfork_version();
  if (!hf_version)
  {
    result.status = stake_result_status::network_version_query_failed;
    result.msg    = ERR_MSG_NETWORK_VERSION_QUERY_FAILED;
    return result;
  }

  const auto& mnode_info  = response.front();
  const auto staking_req = mnode_info.at("staking_requirement").get<uint64_t>();
  const auto total_res = mnode_info.value<uint64_t>("total_reserved",
    mnode_info.at("total_contributed").get<uint64_t>());
  if (amount == 0)
    amount = staking_req * fraction;

  size_t total_existing_contributions = 0; // Count both contributions and reserved spots
  const auto& contributors = mnode_info.at("contributors");
  for (auto const &contributor : contributors)
  {
    total_existing_contributions += contributor.at("locked_contributions").size(); // contribution
    if (auto it = contributor.find("reserved"); it != contributor.end() && it->get<uint64_t>() > contributor.at("amount").get<uint64_t>())
        total_existing_contributions++; // reserved contributor spot
  }

  uint64_t max_contrib_total = staking_req - total_res;
  uint64_t min_contrib_total = master_nodes::get_min_node_contribution(*hf_version, staking_req, total_res, total_existing_contributions);

  bool is_preexisting_contributor = false;
  for (const auto& contributor : contributors)
  {
    address_parse_info info;
    if (!cryptonote::get_account_address_from_str(info, m_nettype, contributor.at("address").get<std::string_view>()))
      continue;

    if (info.address == addr_info.address)
    {
      const auto amount = contributor.at("amount").get<uint64_t>();

      uint64_t reserved_amount_not_contributed_yet = 0;
      if (auto it = contributor.find("reserved"); it != contributor.end())
        reserved_amount_not_contributed_yet = it->get<uint64_t>() - contributor.at("amount").get<uint64_t>();
      max_contrib_total  += reserved_amount_not_contributed_yet;
      is_preexisting_contributor = true;

      if (min_contrib_total == UINT64_MAX || reserved_amount_not_contributed_yet > min_contrib_total)
        min_contrib_total = reserved_amount_not_contributed_yet;
      break;
    }
  }

  if (max_contrib_total == 0)
  {
    result.status = stake_result_status::master_node_contribution_maxed;
    result.msg = tr("The master node cannot receive any more Beldex from this wallet");
    return result;
  }

  const bool full = contributors.size() >= beldex::MAX_NUMBER_OF_CONTRIBUTORS;
  if (full && !is_preexisting_contributor)
  {
    result.status = stake_result_status::master_node_contributors_maxed;
    result.msg = tr("The master node already has the maximum number of participants and this wallet is not one of them");
    return result;
  }

  if (amount < min_contrib_total)
  {
    const uint64_t DUST = beldex::MAX_NUMBER_OF_CONTRIBUTORS;
    if (min_contrib_total - amount <= DUST)
    {
      amount = min_contrib_total;
      result.msg += tr("Seeing as this is insufficient by dust amounts, amount was increased automatically to ");
      result.msg += print_money(min_contrib_total);
      result.msg += "\n";
    }
    else
    {
      result.status = stake_result_status::master_node_insufficient_contribution;
      result.msg.reserve(128);
      result.msg =  tr("You must contribute at least ");
      result.msg += print_money(min_contrib_total);
      result.msg += tr(" beldex to become a contributor for this master node.");
      return result;
    }
  }

  if (amount > max_contrib_total)
  {
    result.msg += tr("You may only contribute up to ");
    result.msg += print_money(max_contrib_total);
    result.msg += tr(" more beldex to this master node. ");
    result.msg += tr("Reducing your stake from ");
    result.msg += print_money(amount);
    result.msg += tr(" to ");
    result.msg += print_money(max_contrib_total);
    result.msg += tr("\n");
    amount = max_contrib_total;
  }

  result.status = stake_result_status::success;
  return result;
}

wallet2::stake_result wallet2::create_stake_tx(const crypto::public_key& master_node_key, uint64_t amount, double amount_fraction, uint32_t priority, std::set<uint32_t> subaddr_indices)
{
  wallet2::stake_result result = {};
  result.status                = wallet2::stake_result_status::invalid;

  cryptonote::address_parse_info addr_info = {};
  addr_info.address = this->get_address();
  //addr_info.address = this->get_account().get_keys().m_account_address;
  //addr_info.is_subaddress = false;
  try
  {
    result = check_stake_allowed(master_node_key, addr_info, amount, amount_fraction);
    if (result.status != stake_result_status::success)
      return result;
  }
  catch (const std::exception& e)
  {
    result.status = stake_result_status::exception_thrown;
    result.msg = ERR_MSG_EXCEPTION_THROWN;
    result.msg += e.what();
    return result;
  }

  const cryptonote::account_public_address& address = addr_info.address;

  std::vector<uint8_t> extra;
  add_master_node_pubkey_to_tx_extra(extra, master_node_key);
  add_master_node_contributor_to_tx_extra(extra, address);

  std::vector<cryptonote::tx_destination_entry> dsts;
  cryptonote::tx_destination_entry de = {};
  de.addr = address;
  de.is_subaddress = false;
  de.amount = amount;
  dsts.push_back(de);

  std::string err, err2;
  const uint64_t bc_height = std::max(get_daemon_blockchain_height(err),
                                      get_daemon_blockchain_target_height(err2));

  if (!err.empty() || !err2.empty())
  {
    result.msg = ERR_MSG_NETWORK_HEIGHT_QUERY_FAILED;
    result.msg += (err.empty() ? err2 : err);
    result.status = stake_result_status::network_height_query_failed;
    return result;
  }

  constexpr uint64_t unlock_at_block = 0; // Infinite staking, no time lock

  try
  {
    if (priority == tx_priority_flash)
    {
      result.status = stake_result_status::no_flash;
      result.msg += tr("Master node stakes cannot use flash priority");
      return result;
    }

    auto hf_version = get_hard_fork_version();
    if (!hf_version)
    {
      result.status = stake_result_status::network_version_query_failed;
      result.msg    = ERR_MSG_NETWORK_VERSION_QUERY_FAILED;
      return result;
    }

    beldex_construct_tx_params tx_params = tools::wallet2::construct_params(*hf_version, txtype::stake, priority);
    auto ptx_vector      = create_transactions_2(dsts, cryptonote::TX_OUTPUT_DECOYS, unlock_at_block, priority, extra, 0, subaddr_indices, tx_params);
    if (ptx_vector.size() == 1)
    {
      result.status = stake_result_status::success;
      result.ptx    = ptx_vector[0];
    }
    else
    {
      result.status = stake_result_status::too_many_transactions_constructed;
      result.msg    = ERR_MSG_TOO_MANY_TXS_CONSTRUCTED;
    }
  }
  catch (const std::exception& e)
  {
    result.status = stake_result_status::exception_thrown;
    result.msg = ERR_MSG_EXCEPTION_THROWN;
    result.msg += e.what();
    return result;
  }

  assert(result.status != stake_result_status::invalid);
  return result;
}

wallet2::register_master_node_result wallet2::create_register_master_node_tx(const std::vector<std::string> &args_, uint32_t subaddr_account)
{
  std::vector<std::string> local_args = args_;
  register_master_node_result result = {};
  result.status                       = register_master_node_result_status::invalid;

  //
  // Parse Tx Args
  //
  std::set<uint32_t> subaddr_indices;
  uint32_t priority = 0;
  {
    if (local_args.size() > 0 && local_args[0].substr(0, 6) == "index=")
    {
      if (!tools::parse_subaddress_indices(local_args[0], subaddr_indices))
      {
        result.status = register_master_node_result_status::subaddr_indices_parse_fail;
        result.msg = tr("Could not parse subaddress indices argument: ") + local_args[0];
        return result;
      }

      local_args.erase(local_args.begin());
    }

    if (local_args.size() > 0 && parse_priority(local_args[0], priority))
      local_args.erase(local_args.begin());

    if (priority == tx_priority_flash)
    {
      result.status = register_master_node_result_status::no_flash;
      result.msg += tr("Master node registrations cannot use flash priority");
      return result;
    }

    if (local_args.size() < 6)
    {
      result.status = register_master_node_result_status::insufficient_num_args;
      result.msg += tr("\nPrepare this command in the daemon with the prepare_registration command");
      result.msg += tr("\nThis command must be run from the daemon that will be acting as a master node");
      return result;
    }
  }

  //
  // Parse Registration Contributor Args
  //
  auto hf_version = get_hard_fork_version();
  if (!hf_version)
  {
    result.status = register_master_node_result_status::network_version_query_failed;
    result.msg    = ERR_MSG_NETWORK_VERSION_QUERY_FAILED;
    return result;
  }

  uint64_t staking_requirement = 0, bc_height = 0;
  master_nodes::contributor_args_t contributor_args = {};
  {
    std::string err, err2;
    bc_height = std::max(get_daemon_blockchain_height(err),
                         get_daemon_blockchain_target_height(err2));
    {
      if (!err.empty() || !err2.empty())
      {
        result.msg = ERR_MSG_NETWORK_HEIGHT_QUERY_FAILED;
        result.msg += (err.empty() ? err2 : err);
        result.status = register_master_node_result_status::network_height_query_failed;
        return result;
      }

      if (!is_synced(1))
      {
        result.status = register_master_node_result_status::wallet_not_synced;
        result.msg    = tr("Wallet is not synced. Please synchronise your wallet to the blockchain");
        return result;
      }
    }

    staking_requirement = master_nodes::get_staking_requirement(bc_height);
    std::vector<std::string> const args(local_args.begin(), local_args.begin() + local_args.size() - 3);
    contributor_args = master_nodes::convert_registration_args(nettype(), args, staking_requirement, *hf_version);

    if (!contributor_args.success)
    {
      result.status = register_master_node_result_status::convert_registration_args_failed;
      result.msg = tr("Could not convert registration args, reason: ") + contributor_args.err_msg;
      return result;
    }
  }

  cryptonote::account_public_address address = contributor_args.addresses[0];
  if (!contains_address(address))
  {
    result.status = register_master_node_result_status::first_address_must_be_primary_address;
    result.msg = tr(
                    "The first reserved address for this registration does not belong to this wallet.\n"
                    "Master node operator must specify an address owned by this wallet for master node registration."
                   );
    return result;
  }


  //
  // Parse Registration Metadata Args
  //
  size_t const timestamp_index  = local_args.size() - 3;
  size_t const key_index        = local_args.size() - 2;
  size_t const signature_index  = local_args.size() - 1;
  const std::string &master_node_key_as_str = local_args[key_index];

  crypto::public_key master_node_key;
  crypto::signature signature;
  uint64_t expiration_timestamp = 0;
  {
    try
    {
      expiration_timestamp = boost::lexical_cast<uint64_t>(local_args[timestamp_index]);
      if (expiration_timestamp <= (uint64_t)time(nullptr) + 600 /* 10 minutes */)
      {
        result.status = register_master_node_result_status::registration_timestamp_expired;
        result.msg    = tr("The registration timestamp has expired.");
        return result;
      }
    }
    catch (const std::exception &e)
    {
      result.status = register_master_node_result_status::registration_timestamp_expired;
      result.msg = tr("The registration timestamp failed to parse: ") + local_args[timestamp_index];
      return result;
    }

    if (!tools::hex_to_type(local_args[key_index], master_node_key))
    {
      result.status = register_master_node_result_status::master_node_key_parse_fail;
      result.msg = tr("Failed to parse master node pubkey");
      return result;
    }

    if (!tools::hex_to_type(local_args[signature_index], signature))
    {
      result.status = register_master_node_result_status::master_node_signature_parse_fail;
      result.msg = tr("Failed to parse master node signature");
      return result;
    }
  }

  try
  {
      master_nodes::validate_contributor_args(*hf_version, contributor_args);
      master_nodes::validate_contributor_args_signature(contributor_args, expiration_timestamp, master_node_key, signature);
  }
  catch(const master_nodes::invalid_contributions &e)
  {
    result.status = register_master_node_result_status::validate_contributor_args_fail;
    result.msg    = e.what();
    return result;
  }

  std::vector<uint8_t> extra;
  add_master_node_contributor_to_tx_extra(extra, address);
  add_master_node_pubkey_to_tx_extra(extra, master_node_key);
  if (!add_master_node_register_to_tx_extra(extra, contributor_args.addresses, contributor_args.portions_for_operator, contributor_args.portions, expiration_timestamp, signature))
  {
    result.status = register_master_node_result_status::master_node_register_serialize_to_tx_extra_fail;
    result.msg    = tr("Failed to serialize master node registration tx extra");
    return result;
  }

  //
  // Check master is able to be registered
  //
  refresh(false);
  {
    const auto [success, response] = get_master_nodes({master_node_key_as_str});
    if (!success)
    {
      result.status = register_master_node_result_status::master_node_list_query_failed;
      result.msg    = ERR_MSG_MASTER_NODE_LIST_QUERY_FAILED;
      return result;
    }

    if (response.size() >= 1)
    {
      result.status = register_master_node_result_status::master_node_cannot_reregister;
      result.msg    = tr("This master node is already registered");
      return result;
    }
  }

  //
  // Create Register Transaction
  //
  {
    uint64_t amount_payable_by_operator = 0;
    {
      const uint64_t DUST                 = beldex::MAX_NUMBER_OF_CONTRIBUTORS;
      uint64_t amount_left                = staking_requirement;
      for (size_t i = 0; i < contributor_args.portions.size(); i++)
      {
        uint64_t amount = master_nodes::portions_to_amount(staking_requirement, contributor_args.portions[i]);
        if (i == 0) amount_payable_by_operator += amount;
        amount_left -= amount;
      }

      if (amount_left <= DUST)
        amount_payable_by_operator += amount_left;
    }

    std::vector<cryptonote::tx_destination_entry> dsts;
    cryptonote::tx_destination_entry de;
    de.addr = address;
    de.is_subaddress = false;
    de.amount = amount_payable_by_operator;
    dsts.push_back(de);

    try
    {
      // NOTE(beldex): We know the address should always be a primary address and has no payment id, so we can ignore the subaddress/payment id field here
      cryptonote::address_parse_info dest = {};
      dest.address                        = address;

      beldex_construct_tx_params tx_params = tools::wallet2::construct_params(*hf_version, txtype::stake, priority);
      auto ptx_vector = create_transactions_2(dsts, cryptonote::TX_OUTPUT_DECOYS, 0 /* unlock_time */, priority, extra, subaddr_account, subaddr_indices, tx_params);
      if (ptx_vector.size() == 1)
      {
        result.status = register_master_node_result_status::success;
        result.ptx    = ptx_vector[0];
      }
      else
      {
        result.status = register_master_node_result_status::too_many_transactions_constructed;
        result.msg    = ERR_MSG_TOO_MANY_TXS_CONSTRUCTED;
      }
    }
    catch (const std::exception& e)
    {
      result.status = register_master_node_result_status::exception_thrown;
      result.msg    = ERR_MSG_EXCEPTION_THROWN;
      result.msg += e.what();
      return result;
    }
  }

  assert(result.status != register_master_node_result_status::invalid);
  return result;
}

wallet2::request_stake_unlock_result wallet2::can_request_stake_unlock(const crypto::public_key &mn_key)
{
  request_stake_unlock_result result = {};
  result.ptx.tx.version = cryptonote::txversion::v4_tx_types;
  result.ptx.tx.type    = cryptonote::txtype::key_image_unlock;

  std::string const mn_key_as_str = tools::type_to_hex(mn_key);
  {
    const auto [success, response] = get_master_nodes({{mn_key_as_str}});
    if (!success)
    {
      result.msg = tr("Failed to retrieve master node data from daemon");
      return result;
    }

    if (response.empty())
    {
      result.msg = tr("No master node is known for: ") + mn_key_as_str;
      return result;
    }

    cryptonote::account_public_address const primary_address = get_address();
    nlohmann::json contributions{};
    bool found = false;
    auto const& node_info = response[0];
    for (auto const &contributor : node_info["contributors"])
    {
      address_parse_info address_info = {};
      cryptonote::get_account_address_from_str(address_info, nettype(), contributor["address"].get<std::string_view>());

      if (address_info.address != primary_address)
        continue;

      found = true;
      contributions = contributor["locked_contributions"];
      break;
    }

    if (!found)
    {
      result.msg = tr("No contributions recognised by this wallet in master node: ") + mn_key_as_str;
      return result;
    }

    std::string error_msg;
    uint64_t cur_height = get_daemon_blockchain_height(error_msg);

    cryptonote::tx_extra_tx_key_image_unlock unlock = {};
    {
      uint64_t curr_height = 0;
      {
        std::string err_msg;
        curr_height = get_daemon_blockchain_height(err_msg);
        if (!err_msg.empty())
        {
          result.msg = tr("unable to get network blockchain height from daemon: ") + err_msg;
          return result;
        }
      }

      result.msg.reserve(1024);
      auto const &contribution = contributions[0];
      if (node_info["requested_unlock_height"].get<uint64_t>() != 0)
      {
        result.msg.append("Key image: ");
        result.msg.append(contribution["key_image"].get<std::string_view>());
        result.msg.append(" has already been requested to be unlocked, unlocking at height: ");
        result.msg.append(node_info["requested_unlock_height"].get<std::string_view>());
        result.msg.append(" (about ");
        result.msg.append(tools::get_human_readable_timespan(std::chrono::seconds((node_info["requested_unlock_height"].get<uint64_t>() - curr_height) * TARGET_BLOCK_TIME)));
        result.msg.append(")");
        return result;
      }

      if((contribution["amount"] < master_nodes::SMALL_CONTRIBUTOR_THRESHOLD * beldex::COIN ) && ((cur_height - node_info["registration_height"].get<uint64_t>()) <  master_nodes::SMALL_CONTRIBUTOR_UNLOCK_TIMER))
      {
        result.msg = tr("you can't give the unlock command! you have to wait upto ") + std::to_string(node_info["registration_height"].get<uint64_t>() + master_nodes::SMALL_CONTRIBUTOR_UNLOCK_TIMER - cur_height) + " Blocks or "+ std::to_string((node_info["registration_height"].get<uint64_t>() + master_nodes::SMALL_CONTRIBUTOR_UNLOCK_TIMER - cur_height)/ (master_nodes::SMALL_CONTRIBUTOR_UNLOCK_TIMER / 30)) + " days approx";
        result.success = false;
        return result;
      }

      result.msg.append("You are requesting to unlock a stake of: ");
      result.msg.append(cryptonote::print_money(contribution["amount"].get<uint64_t>()));
      result.msg.append(" Beldex from the master node network.\nThis will schedule the master node: ");
      result.msg.append(node_info["master_node_pubkey"].get<std::string_view>());
      result.msg.append(" for deactivation.");
      if (node_info["contributors"].size() > 1) {
          result.msg.append(" The stakes of the master node's ");
          result.msg.append(std::to_string(node_info["contributors"].size() - 1));
          result.msg.append(" other contributors will unlock at the same time.");
      }
      result.msg.append("\n\n");
      auto hf_version = get_hard_fork_version();
      if (!hf_version)
      {
        result.msg    = ERR_MSG_NETWORK_VERSION_QUERY_FAILED;
        return result;
      }
      uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(nettype(), curr_height, *hf_version);
      result.msg.append("You will continue receiving rewards until the master node expires at the estimated height: ");
      result.msg.append(std::to_string(unlock_height));
      result.msg.append(" (about ");
      result.msg.append(tools::get_human_readable_timespan(std::chrono::seconds((unlock_height - curr_height) * TARGET_BLOCK_TIME)));
      result.msg.append(")");

      if(!tools::hex_to_type(contribution["key_image"].get<std::string_view>(), unlock.key_image))
      {
        result.msg = tr("Failed to parse hex representation of key image: ") + contribution["key_image"].get<std::string>();
        return result;
      }

      // We used to use a 32-byte time value concatenated to itself 8 times as a message hash, but
      // that accomplishes nothing (there is no point in using a nonce in the message itself: a
      // signature already has its own nonce), so now we just sign with a null hash and always send
      // out a nonce value of 0.  The nonce value, unfortunately, can't be easily removed from the
      // key image unlock tx_extra data without versioning/replacing it, so we still send this 0,
      // but this will hopefully make it easier in the future to eliminate from the tx extra.
      unlock.nonce = tx_extra_tx_key_image_unlock::FAKE_NONCE;
      try {
        if (!generate_signature_for_request_stake_unlock(unlock.key_image, unlock.signature))
        {
          result.msg = tr("Failed to generate signature to sign request. The key image: ") + contribution["key_image"].get<std::string>() + tr(" doesn't belong to this wallet");
          return result;
        }
      } catch (const std::exception& e) {
        result.msg = tr("Failed to generate unlock signature: ") + std::string(e.what());
        return result;
      }
    }

    add_master_node_pubkey_to_tx_extra(result.ptx.tx.extra, mn_key);
    add_tx_key_image_unlock_to_tx_extra(result.ptx.tx.extra, unlock);
  }

  result.success = true;
  return result;
}

struct bns_prepared_args
{
  bool prepared;
  operator bool() const { return prepared; }
  bns::mapping_value      encrypted_bchat_value;
  bns::mapping_value      encrypted_wallet_value;
  bns::mapping_value      encrypted_belnet_value;
  bns::mapping_value      encrypted_eth_addr_value;
  crypto::hash            name_hash;
  bns::generic_owner      owner;
  bns::generic_owner      backup_owner;
  bns::generic_signature  signature;
  crypto::hash            prev_txid;
};

static bool try_generate_bns_signature(wallet2 const &wallet, std::string const &curr_owner, std::string const *new_owner, std::string const *new_backup_owner, bns_prepared_args &result)
{
  cryptonote::address_parse_info curr_owner_parsed = {};
  if (!cryptonote::get_account_address_from_str(curr_owner_parsed, wallet.nettype(), curr_owner))
      return false;

  std::optional<cryptonote::subaddress_index> index = wallet.get_subaddress_index(curr_owner_parsed.address);
  if (!index) return false;

  auto sig_data = bns::tx_extra_signature(
      result.encrypted_bchat_value.to_view(),
      result.encrypted_wallet_value.to_view(),
      result.encrypted_belnet_value.to_view(),
      result.encrypted_eth_addr_value.to_view(),
      new_owner ? &result.owner : nullptr,
      new_backup_owner ? &result.backup_owner : nullptr,
      result.prev_txid);
  if (sig_data.empty()) return false;

  auto& account = wallet.get_account();
  auto& hwdev = account.get_device();
  hw::mode_resetter rst{hwdev};
  hwdev.generate_bns_signature(sig_data, account.get_keys(), *index, result.signature.monero);
  result.signature.type = bns::generic_owner_sig_type::monero;

  return true;
}

static bns_prepared_args prepare_tx_extra_beldex_name_system_values(wallet2 const &wallet,
                                                                  uint32_t priority,
                                                                  std::string name,
                                                                  std::string const *value_bchat,
                                                                  std::string const *value_wallet,
                                                                  std::string const *value_belnet,
                                                                  std::string const *value_eth_addr,
                                                                  std::string const *owner,
                                                                  std::string const *backup_owner,
                                                                  bool make_signature,
                                                                  bns::bns_tx_type txtype,
                                                                  uint32_t account_index,
                                                                  std::string *reason,
                                                                  nlohmann::json* record = nullptr)
{
  bns_prepared_args result = {};
  if (priority == tools::tx_priority_flash)
  {
    if (reason) *reason = "Can not request a flash TX for Beldex Name Service transactions";
    return {};
  }

  name = tools::lowercase_ascii_string(name);
  if (!bns::validate_bns_name(name, reason))
    return {};

  result.name_hash = bns::name_to_hash(name);
  if (value_bchat)
  {
    if (!bns::mapping_value::validate(wallet.nettype(), bns::mapping_type::bchat, *value_bchat, &result.encrypted_bchat_value, reason))
      return {};

    if (!result.encrypted_bchat_value.encrypt(name, &result.name_hash))
    {
      if (reason) *reason = "Fail to encrypt mapping value=" + *value_bchat;
      return {};
    }
  }

  if (value_eth_addr)
  {
    if (!bns::mapping_value::validate(wallet.nettype(), bns::mapping_type::eth_addr, *value_eth_addr, &result.encrypted_eth_addr_value, reason))
      return {};

    if (!result.encrypted_eth_addr_value.encrypt(name, &result.name_hash))
    {
      if (reason) *reason = "Fail to encrypt mapping value=" + *value_eth_addr;
      return {};
    }
  }

  if (value_wallet)
  {
    if (!bns::mapping_value::validate(wallet.nettype(), bns::mapping_type::wallet, *value_wallet, &result.encrypted_wallet_value, reason))
      return {};

    if (!result.encrypted_wallet_value.encrypt(name, &result.name_hash))
    {
      if (reason) *reason = "Fail to encrypt mapping value=" + *value_wallet;
      return {};
    }
  }

  if (value_belnet)
  {
    if (!bns::mapping_value::validate(wallet.nettype(), bns::mapping_type::belnet, *value_belnet, &result.encrypted_belnet_value, reason))
      return {};

    if (!result.encrypted_belnet_value.encrypt(name, &result.name_hash))
    {
      if (reason) *reason = "Fail to encrypt mapping value=" + *value_belnet;
      return {};
    }
  }

  if (owner && !bns::parse_owner_to_generic_owner(wallet.nettype(), *owner, result.owner, reason))
      return {};

  if (backup_owner && !bns::parse_owner_to_generic_owner(wallet.nettype(), *backup_owner, result.backup_owner, reason))
      return {};

  {
    std::vector<std::string> name_hash{};
    name_hash.push_back(oxenc::to_base64(tools::view_guts(result.name_hash)));
    auto [success, response] = wallet.bns_names_to_owners({{"name_hash", name_hash}});
    bool bad_resp = false;
    nlohmann::json tmp;
    if (!success)
      bad_resp = true;
    else if(response.is_null()) {
      if (record)
        *record = nullptr;
      else
        record = &tmp;
    }
    else {
      if (record)
        *record = std::move(response.front());
      else
        record = &response.front();
    }
      

    if (bad_resp) {
      if (reason)
          *reason = "Failed to query previous owner for BNS entry: communication with daemon failed";
      return result;
    }
    
    const auto& rec = *record;

    if (!rec.is_null()) {
        auto txid = rec["txid"].get<std::string_view>();
        if (!tools::hex_to_type(txid, result.prev_txid)) {
            if (reason)
                *reason ="Failed to convert response txid=" + (std::string)txid + " from the daemon into a 32 byte hash, it must be a 64 char hex string";
            return result;
        }
    }

    if ((txtype == bns::bns_tx_type::update && make_signature) || (txtype == bns::bns_tx_type::renew))
    {
      if (rec.is_null())
      {
        if (reason) *reason = "Signature requested when preparing BNS TX but record to update/renew does not exist";
        return result;
      }

      cryptonote::address_parse_info curr_owner_parsed        = {};
      cryptonote::address_parse_info curr_backup_owner_parsed = {};
      auto rowner = rec["owner"].get<std::string>();
      std::string rbackup_owner = rec.value("backup_owner", "");
      bool curr_owner        = cryptonote::get_account_address_from_str(curr_owner_parsed, wallet.nettype(), rowner);
      bool curr_backup_owner = rbackup_owner.size() && cryptonote::get_account_address_from_str(curr_backup_owner_parsed, wallet.nettype(), rbackup_owner);
      if (!try_generate_bns_signature(wallet, rowner, owner, backup_owner, result))
      {
        if (rbackup_owner.empty()  || !try_generate_bns_signature(wallet, rbackup_owner, owner, backup_owner, result))
        {
          if (reason)
          {
            *reason = "Signature requested when preparing BNS TX, but this wallet is not the owner of the record owner=" + rowner;
            if (rbackup_owner.empty()) *reason += ", backup_owner=" + rbackup_owner;
          }
          return result;
        }
      }
    }
  }

  result.prepared = true;
  return result;
}

std::vector<wallet2::pending_tx> wallet2::bns_create_buy_mapping_tx(bns::mapping_years mapping_years,
                                                                    std::string const *owner,
                                                                    std::string const *backup_owner,
                                                                    std::string name,
                                                                    std::string const *value_bchat,
                                                                    std::string const *value_wallet,
                                                                    std::string const *value_belnet,
                                                                    std::string const *value_eth_addr,
                                                                    std::string *reason,
                                                                    uint32_t priority,
                                                                    uint32_t account_index,
                                                                    std::set<uint32_t> subaddr_indices)
{
  nlohmann::json response;
  constexpr bool make_signature = false;
  bns_prepared_args prepared_args = prepare_tx_extra_beldex_name_system_values(*this, priority, name, value_bchat, value_wallet, value_belnet,value_eth_addr, owner, backup_owner, make_signature, bns::bns_tx_type::buy, account_index, reason, &response);
  if (!owner)
    prepared_args.owner = bns::make_monero_owner(get_subaddress({account_index, 0}), account_index != 0);

  if (!prepared_args)
    return {};

  std::vector<uint8_t> extra;
  auto entry = cryptonote::tx_extra_beldex_name_system::make_buy(
      prepared_args.owner,
      backup_owner ? &prepared_args.backup_owner : nullptr,
      mapping_years,
      prepared_args.name_hash,
      prepared_args.encrypted_bchat_value.to_string(),
      prepared_args.encrypted_wallet_value.to_string(),
      prepared_args.encrypted_belnet_value.to_string(),
      prepared_args.encrypted_eth_addr_value.to_string(),
      prepared_args.prev_txid);
  add_beldex_name_system_to_tx_extra(extra, entry);

  auto hf_version = get_hard_fork_version();
  if (!hf_version)
  {
    if (reason) *reason = ERR_MSG_NETWORK_VERSION_QUERY_FAILED;
    return {};
  }

  if (hf_version <= hf::hf17_POS)
  {
    if (reason) *reason = ERR_MSG_BNS_HF_VERSION;
    return {};
  }
  beldex_construct_tx_params tx_params = wallet2::construct_params(*hf_version, txtype::beldex_name_system, priority, 0, mapping_years);
  auto result = create_transactions_2({} /*dests*/,
                                      cryptonote::TX_OUTPUT_DECOYS,
                                      0 /*unlock_at_block*/,
                                      priority,
                                      extra,
                                      account_index,
                                      subaddr_indices,
                                      tx_params);
  return result;
}

std::optional<bns::mapping_years> wallet2::bns_validate_years(std::string_view map_years, std::string *reason)
{
  if (!map_years.empty())
  {
    if (tools::string_iequal_any(map_years, "1y", "1year"))
      return bns::mapping_years::bns_1year;
    else if (tools::string_iequal_any(map_years, "2y", "2years"))
      return bns::mapping_years::bns_2years;
    else if (tools::string_iequal_any(map_years, "5y", "5years"))
      return bns::mapping_years::bns_5years;
    else if (tools::string_iequal_any(map_years, "10y", "10years"))
      return bns::mapping_years::bns_10years;
    
    if (reason) *reason = "Unsupported BNS mapping_years \"" + std::string{map_years} + "\"; supported years are: 1y, 2y, 5y, 10y";
  }
  else{
    if (reason) *reason = "Given years is not in a correct format (or) field is not specified; years = {1y, 2y, 5y, 10y}";
  }
  return std::nullopt;
}

std::vector<wallet2::pending_tx> wallet2::bns_create_renewal_tx(
    bns::mapping_years map_years,
    std::string name,
    std::string *reason,
    uint32_t priority,
    uint32_t account_index,
    std::set<uint32_t> subaddr_indices,
    nlohmann::json *response
    )
{
  constexpr bool make_signature = false;
  bns_prepared_args prepared_args = prepare_tx_extra_beldex_name_system_values(*this, priority, name, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, make_signature, bns::bns_tx_type::renew, account_index, reason, response);

  if (!prepared_args)
    return {};

  std::vector<uint8_t> extra;
  auto entry = cryptonote::tx_extra_beldex_name_system::make_renew(
      prepared_args.signature,
      map_years,
      prepared_args.name_hash,
      prepared_args.prev_txid);
  add_beldex_name_system_to_tx_extra(extra, entry);

  auto hf_version = get_hard_fork_version();
  if (!hf_version)
  {
    if (reason) *reason = ERR_MSG_NETWORK_VERSION_QUERY_FAILED;
    return {};
  }

  beldex_construct_tx_params tx_params = wallet2::construct_params(*hf_version, txtype::beldex_name_system, priority, 0, map_years);
  auto result = create_transactions_2({} /*dests*/,
                                      cryptonote::TX_OUTPUT_DECOYS,
                                      0 /*unlock_at_block*/,
                                      priority,
                                      extra,
                                      account_index,
                                      subaddr_indices,
                                      tx_params);
  return result;
}


std::vector<wallet2::pending_tx> wallet2::bns_create_update_mapping_tx(std::string name,
                                                                       std::string const *value_bchat,
                                                                       std::string const *value_wallet,
                                                                       std::string const *value_belnet,
                                                                       std::string const *value_eth_addr,
                                                                       std::string const *owner,
                                                                       std::string const *backup_owner,
                                                                       std::string const *signature,
                                                                       std::string *reason,
                                                                       uint32_t priority,
                                                                       uint32_t account_index,
                                                                       std::set<uint32_t> subaddr_indices,
                                                                       nlohmann::json *response)
{
  if (!value_bchat && !value_wallet && !value_belnet && !value_eth_addr && !owner && !backup_owner)
  {
    if (reason) *reason = "Value_bchat, Value_wallet, Value_belnet, value_eth_addr, owner and backup owner are not specified. Atleast one field must be specified for updating the BNS record";
    return {};
  }

  bool make_signature = signature == nullptr;
  bns_prepared_args prepared_args = prepare_tx_extra_beldex_name_system_values(*this, priority, name, value_bchat, value_wallet, value_belnet, value_eth_addr, owner, backup_owner, make_signature, bns::bns_tx_type::update, account_index, reason, response);
  if (!prepared_args) return {};

  if (!make_signature)
  {
    if (!tools::hex_to_type(*signature, prepared_args.signature.ed25519))
    {
      if (reason) *reason = "Hex signature provided failed to convert to a signature, signature=" + *signature;
      return {};
    }
  }

  std::vector<uint8_t> extra;
  auto entry = cryptonote::tx_extra_beldex_name_system::make_update(prepared_args.signature,
                                                                  prepared_args.name_hash,
                                                                  prepared_args.encrypted_bchat_value.to_view(),
                                                                  prepared_args.encrypted_wallet_value.to_view(),
                                                                  prepared_args.encrypted_belnet_value.to_view(),
                                                                  prepared_args.encrypted_eth_addr_value.to_view(),
                                                                  owner ? &prepared_args.owner : nullptr,
                                                                  backup_owner ? &prepared_args.backup_owner : nullptr,
                                                                  prepared_args.prev_txid);
  add_beldex_name_system_to_tx_extra(extra, entry);
  auto hf_version = get_hard_fork_version();
  if (!hf_version)
  {
    if (reason) *reason = ERR_MSG_NETWORK_VERSION_QUERY_FAILED;
    return {};
  }
  beldex_construct_tx_params tx_params = wallet2::construct_params(*hf_version, txtype::beldex_name_system, priority, 0,(owner || backup_owner) ? bns::mapping_years::update_owner_record : bns::mapping_years::update_record_internal);

  auto result = create_transactions_2({} /*dests*/,
                                      cryptonote::TX_OUTPUT_DECOYS,
                                      0 /*unlock_at_block*/,
                                      priority,
                                      extra,
                                      account_index,
                                      subaddr_indices,
                                      tx_params);
  return result;
}

bool wallet2::lock_keys_file()
{
  if (m_wallet_file.empty())
    return true;
  if (m_keys_file_locker)
  {
    MDEBUG(m_keys_file << " is already locked.");
    return false;
  }
  m_keys_file_locker.reset(new tools::file_locker(m_keys_file));
  return true;
}

bool wallet2::unlock_keys_file()
{
  if (m_wallet_file.empty())
    return true;
  if (!m_keys_file_locker)
  {
    MDEBUG(m_keys_file << " is already unlocked.");
    return false;
  }
  m_keys_file_locker.reset();
  return true;
}
bool wallet2::bns_make_update_mapping_signature(std::string name,
                                                std::string const *value_bchat,
                                                std::string const *value_wallet,
                                                std::string const *value_belnet,
                                                std::string const *value_eth_addr,
                                                std::string const *owner,
                                                std::string const *backup_owner,
                                                bns::generic_signature &signature,
                                                uint32_t account_index,
                                                std::string *reason)
{
  nlohmann::json response;
  constexpr bool make_signature = true;
  bns_prepared_args prepared_args = prepare_tx_extra_beldex_name_system_values(*this, tx_priority_unimportant, name, value_bchat, value_wallet, value_belnet, value_eth_addr, owner, backup_owner, make_signature, bns::bns_tx_type::update, account_index, reason, &response);
  if (!prepared_args) return false;

  if (prepared_args.prev_txid == crypto::null_hash)
  {
    if (reason) *reason = "name=\"" + name + std::string("\" does not have a corresponding BNS record, the mapping is available for purchase, update signature is not required.");
    return false;
  }

  signature = std::move(prepared_args.signature);
  return true;
}

bool wallet2::is_keys_file_locked() const
{
  if (m_wallet_file.empty())
    return false;
  return m_keys_file_locker->locked();
}

bool wallet2::lock_background_keys_file(const std::string &background_keys_file)
{
  if (background_keys_file.empty() || !fs::exists(background_keys_file))
    return true;
  if (m_background_keys_file_locker && m_background_keys_file_locker->locked())
    return true;
  m_background_keys_file_locker.reset(new tools::file_locker(background_keys_file));
  return m_background_keys_file_locker->locked();
}

bool wallet2::unlock_background_keys_file()
{
  if (!m_background_keys_file_locker)
  {
    MDEBUG("background keys file locker is not set");
    return false;
  }
  m_background_keys_file_locker.reset();
  return true;
}

bool wallet2::is_background_keys_file_locked() const
{
  if (!m_background_keys_file_locker)
    return false;
  return m_background_keys_file_locker->locked();
}

bool wallet2::tx_add_fake_output(std::vector<std::vector<tools::wallet2::get_outs_entry>> &outs, uint64_t global_index, const crypto::public_key& output_public_key, const rct::key& mask, uint64_t real_index, bool unlocked, const crypto::token_id& blinded_token_id) const
{
  if (!unlocked) // don't add locked outs
    return false;
  if (global_index == real_index) // don't re-add real one
    return false;
  auto item = std::make_tuple(global_index, output_public_key, mask, blinded_token_id);
  CHECK_AND_ASSERT_MES(!outs.empty(), false, "internal error: outs is empty");
  if (std::find(outs.back().begin(), outs.back().end(), item) != outs.back().end()) // don't add duplicates
    return false;
  // check the keys are valid
  if (!rct::isInMainSubgroup(rct::pk2rct(output_public_key)))
  {
    // TODO(beldex): FIXME(beldex): Payouts to the null master node address are
    // transactions constructed with an invalid public key and fail this check.

    // Technically we should not be mixing them- but in test environments like
    // devnet/testnet where there may be extended periods of time where there
    // are many payouts to the null master node, then during fake output
    // selection they are considered invalid.

    // And upon removing all of them, we end up with insufficient outputs to
    // construct a valid mixin for the transaction. This causes construction to
    // spuriously fail reliably on such networks.

    // So for now, let it slide on test networks. Ideally we want to fix this,
    // such that we never include them for "correctness" of the network.

    // For mainnet though, enforce this check. If we start failing to construct
    // transaction(s) on the mainnet due to invalid keys then we want to know
    // and address it, as it is at the moment mainnet is not affected by this
    // and so we want the added correctness this check offers.
    if (nettype() == network_type::MAINNET)
    {
      MWARNING("Key " << output_public_key << " at index " << global_index << " is not in the main subgroup");
      return false;
    }
  }
  if (!rct::isInMainSubgroup(mask))
  {
    MWARNING("Commitment " << mask << " at index " << global_index << " is not in the main subgroup");
    return false;
  }
//  if (is_output_blackballed(output_public_key)) // don't add blackballed outputs
//    return false;
  outs.back().push_back(item);
  return true;
}

void wallet2::light_wallet_get_outs(std::vector<std::vector<tools::wallet2::get_outs_entry>> &outs, const std::vector<size_t> &selected_transfers, size_t fake_outputs_count) {
  MDEBUG("LIGHTWALLET - Getting random outs");
  light_rpc::GET_RANDOM_OUTS::request oreq{};
  light_rpc::GET_RANDOM_OUTS::response ores{};
  size_t light_wallet_requested_outputs_count = (size_t)((fake_outputs_count + 1) * 1.5 + 1);
  // Amounts to ask for
  // MyMonero api handle amounts and fees as strings
  for(size_t idx: selected_transfers) {
    const uint64_t ask_amount = m_transfers[idx].is_rct() ? 0 : m_transfers[idx].amount();
    std::ostringstream amount_ss;
    amount_ss << ask_amount;
    oreq.amounts.push_back(amount_ss.str());
  }

  oreq.count = light_wallet_requested_outputs_count;
  bool r = invoke_http<light_rpc::GET_RANDOM_OUTS>(oreq, ores);
  THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_random_outs");
  THROW_WALLET_EXCEPTION_IF(ores.amount_outs.empty() , error::wallet_internal_error, "No outputs received from light wallet node. Error: " + ores.Error);
  // Check if we got enough outputs for each amount
  for(auto& out: ores.amount_outs) {
    const uint64_t out_amount = boost::lexical_cast<uint64_t>(out.amount);
    THROW_WALLET_EXCEPTION_IF(out.outputs.size() < light_wallet_requested_outputs_count , error::wallet_internal_error, "Not enough outputs for amount: " + boost::lexical_cast<std::string>(out.amount));
    MDEBUG(out.outputs.size() << " outputs for amount "+ boost::lexical_cast<std::string>(out.amount) + " received from light wallet node");
  }

  MDEBUG("selected transfers size: " << selected_transfers.size());

  for(size_t idx: selected_transfers)
  {
    // Create new index
    outs.push_back(std::vector<get_outs_entry>());
    outs.back().reserve(fake_outputs_count + 1);

    // add real output first
    const transfer_details &td = m_transfers[idx];
    const uint64_t amount = td.is_rct() ? 0 : td.amount();
    outs.back().push_back(std::make_tuple(td.m_global_output_index, td.get_public_key(), rct::commit(td.amount(), td.m_mask), crypto::null_tid));
    MDEBUG("added real output " << tools::type_to_hex(td.get_public_key()));

    // Even if the lightwallet server returns random outputs, we pick them randomly.
    std::vector<size_t> order;
    order.resize(light_wallet_requested_outputs_count);
    for (size_t n = 0; n < order.size(); ++n)
      order[n] = n;
    std::shuffle(order.begin(), order.end(), crypto::random_device{});


    LOG_PRINT_L2("Looking for " << (fake_outputs_count+1) << " outputs with amounts " << print_money(td.is_rct() ? 0 : td.amount()));
    MDEBUG("OUTS SIZE: " << outs.back().size());
    for (size_t o = 0; o < light_wallet_requested_outputs_count && outs.back().size() < fake_outputs_count + 1; ++o)
    {
      // Random pick
      size_t i = order[o];

      // Find which random output key to use
      bool found_amount = false;
      size_t amount_key;
      for(amount_key = 0; amount_key < ores.amount_outs.size(); ++amount_key)
      {
        if(boost::lexical_cast<uint64_t>(ores.amount_outs[amount_key].amount) == amount) {
          found_amount = true;
          break;
        }
      }
      THROW_WALLET_EXCEPTION_IF(!found_amount , error::wallet_internal_error, "Outputs for amount " + boost::lexical_cast<std::string>(amount) + " not found" );

      LOG_PRINT_L2("Index " << i << "/" << light_wallet_requested_outputs_count << ": idx " << ores.amount_outs[amount_key].outputs[i].global_index << " (real " << td.m_global_output_index << "), unlocked " << "(always in light)" << ", key " << ores.amount_outs[0].outputs[i].public_key);

      // Convert light wallet string data to proper data structures
      crypto::public_key tx_public_key;
      rct::key mask{}; // decrypted mask - not used here
      rct::key rct_commit{};
      const auto& pkey = ores.amount_outs[amount_key].outputs[i].public_key;
      THROW_WALLET_EXCEPTION_IF(pkey.size() != 64 || !oxenc::is_hex(pkey), error::wallet_internal_error, "Invalid public_key");
      tools::hex_to_type(ores.amount_outs[amount_key].outputs[i].public_key, tx_public_key);
      const uint64_t global_index = ores.amount_outs[amount_key].outputs[i].global_index;
      if(!light_wallet_parse_rct_str(ores.amount_outs[amount_key].outputs[i].rct, tx_public_key, 0, mask, rct_commit, false))
        rct_commit = rct::zeroCommit(td.amount());

      if (tx_add_fake_output(outs, global_index, tx_public_key, rct_commit, td.m_global_output_index, true)) {
        MDEBUG("added fake output " << ores.amount_outs[amount_key].outputs[i].public_key);
        MDEBUG("index " << global_index);
      }
    }

    THROW_WALLET_EXCEPTION_IF(outs.back().size() < fake_outputs_count + 1 , error::wallet_internal_error, "Not enough fake outputs found" );

    // Real output is the first. Shuffle outputs
    MTRACE(outs.back().size() << " outputs added. Sorting outputs by index:");
    std::sort(outs.back().begin(), outs.back().end(), [](const get_outs_entry &a, const get_outs_entry &b) { return std::get<0>(a) < std::get<0>(b); });

    // Print output order
    for(auto added_out: outs.back())
      MTRACE(std::get<0>(added_out));

  }
}

std::pair<std::set<uint64_t>, size_t> outs_unique(const std::vector<std::vector<tools::wallet2::get_outs_entry>> &outs)
{
  std::set<uint64_t> unique;
  size_t total = 0;

  for (const auto &it : outs)
  {
    for (const auto &out : it)
    {
      const uint64_t global_index = std::get<0>(out);
      unique.insert(global_index);
    }
    total += it.size();
  }

  return std::make_pair(std::move(unique), total);
}

void wallet2::get_outs(std::vector<std::vector<tools::wallet2::get_outs_entry>> &outs, const std::vector<size_t> &selected_transfers, size_t fake_outputs_count, bool has_rct)
{
  std::vector<uint64_t> rct_offsets;
  for (size_t attempts = 3; attempts > 0; --attempts)
  {
    get_outs(outs, selected_transfers, fake_outputs_count, rct_offsets, has_rct);

    const auto unique = outs_unique(outs);
    if (tx_sanity_check(unique.first, unique.second, rct_offsets.empty() ? 0 : rct_offsets.back()))
    {
      return;
    }

    std::vector<crypto::key_image> key_images;
    key_images.reserve(selected_transfers.size());
    std::for_each(selected_transfers.begin(), selected_transfers.end(), [this, &key_images](size_t index) {
      key_images.push_back(m_transfers[index].m_key_image);
    });
    unset_ring(key_images);
  }

  THROW_WALLET_EXCEPTION(error::wallet_internal_error, tr("Transaction sanity check failed"));
}

void wallet2::get_outs(std::vector<std::vector<tools::wallet2::get_outs_entry>> &outs, const std::vector<size_t> &selected_transfers, size_t fake_outputs_count, std::vector<uint64_t> &rct_offsets, bool has_rct)
{
  LOG_PRINT_L2("fake_outputs_count: " << fake_outputs_count);
  outs.clear();

  if(m_light_wallet && fake_outputs_count > 0) {
    light_wallet_get_outs(outs, selected_transfers, fake_outputs_count);
    return;
  }


  if (fake_outputs_count > 0)
  {
    uint64_t segregation_fork_height = get_segregation_fork_height();
    // check whether we're shortly after the fork
    uint64_t height;
    if (!m_node_rpc_proxy.get_height(height))
      THROW_WALLET_EXCEPTION(tools::error::no_connection_to_daemon, __func__);

    bool is_shortly_after_segregation_fork = height >= segregation_fork_height && height < segregation_fork_height + SEGREGATION_FORK_VICINITY;
    bool is_after_segregation_fork = height >= segregation_fork_height;

    // if we have at least one rct out, get native and token bucketed distributions
    uint64_t native_start_height, token_start_height;
    std::vector<uint64_t> native_offsets, native_output_indices;
    std::vector<uint64_t> token_offsets,  token_output_indices;
    std::vector<uint64_t> amounts;
    const bool has_rct_distribution = has_rct && get_rct_distribution(
        native_start_height, native_offsets, native_output_indices,
        token_start_height,  token_offsets,  token_output_indices);

    // get histogram for the amounts we need
    {
      uint64_t max_native_rct_index = 0;
      uint64_t max_token_rct_index = 0;
      bool needs_native_rct_distribution = false;
      bool needs_token_rct_distribution = false;
      for (size_t idx: selected_transfers)
      {
        if (m_transfers[idx].is_rct())
        {
          if (m_transfers[idx].is_zyphora())
          {
            needs_token_rct_distribution = true;
            max_token_rct_index = std::max(max_token_rct_index, m_transfers[idx].m_global_output_index);
          }
          else
          {
            needs_native_rct_distribution = true;
            max_native_rct_index = std::max(max_native_rct_index, m_transfers[idx].m_global_output_index);
          }
        }

        // request histogram for all outputs, except 0 if we have the rct distribution
        if (!m_transfers[idx].is_rct() || !has_rct_distribution)
        {
          amounts.push_back(m_transfers[idx].is_rct() ? 0 : m_transfers[idx].amount());
        }
      }

      if (has_rct_distribution)
      {
        // Sanity-check each bucket independently. The per-bucket distributions are filtered, so
        // their counts cannot be compared directly against global amount-0 output indices.
        // The decoy picker translates bucket ranks through these lists; every
        // downstream use (ring bound, direct enumeration, back() checks and
        // the distinct-pick loop exit) assumes they are strictly increasing,
        // so a daemon sending unsorted or duplicated indices must be rejected
        // here rather than skew rings or stall picking later.
        const auto strictly_increasing = [](const std::vector<uint64_t>& v) {
          return std::adjacent_find(v.begin(), v.end(),
              [](uint64_t a, uint64_t b) { return a >= b; }) == v.end();
        };

        if (needs_native_rct_distribution)
        {
          THROW_WALLET_EXCEPTION_IF(native_offsets.size() <= DEFAULT_TX_SPENDABLE_AGE_V17,
              error::get_output_distribution, "Not enough native rct outputs");
          THROW_WALLET_EXCEPTION_IF(native_output_indices.empty(),
              error::get_output_distribution, "Daemon did not provide native output indices");
          THROW_WALLET_EXCEPTION_IF(native_output_indices.back() < max_native_rct_index,
              error::get_output_distribution, "Daemon reports suspicious native rct output indices");
          THROW_WALLET_EXCEPTION_IF(!strictly_increasing(native_output_indices),
              error::get_output_distribution, "Daemon native output indices are not strictly increasing");
        }

        if (needs_token_rct_distribution)
        {
          THROW_WALLET_EXCEPTION_IF(token_offsets.size() <= DEFAULT_TX_SPENDABLE_AGE_V17,
              error::get_output_distribution, "Not enough token rct outputs");
          THROW_WALLET_EXCEPTION_IF(token_output_indices.empty(),
              error::get_output_distribution, "Daemon did not provide token output indices");
          THROW_WALLET_EXCEPTION_IF(token_output_indices.back() < max_token_rct_index,
              error::get_output_distribution, "Daemon reports suspicious token rct output indices");
          THROW_WALLET_EXCEPTION_IF(!strictly_increasing(token_output_indices),
              error::get_output_distribution, "Daemon token output indices are not strictly increasing");
        }
      }
    }

    std::vector<uint64_t> output_blacklist;
    if (!get_output_blacklist(output_blacklist))
      THROW_WALLET_EXCEPTION_IF(true, error::get_output_blacklist, "Couldn't retrive list of outputs that are to be excluded from selection");

    std::sort(output_blacklist.begin(), output_blacklist.end());
    const size_t total_rct_offsets = native_offsets.size() + token_offsets.size();
    if (output_blacklist.size() * 0.05 > (double)total_rct_offsets)
    {
      MWARNING("More than 5% of outputs are blacklisted ("
               << output_blacklist.size() << "/" << total_rct_offsets
               << "), please notify the Beldex developers");
    }
    
    nlohmann::json res;
    if (!amounts.empty())
    {
      std::sort(amounts.begin(), amounts.end());
      auto end = std::unique(amounts.begin(), amounts.end());
      amounts.resize(std::distance(amounts.begin(), end));
      nlohmann::json req_params{
        {"amounts", amounts},
        {"unlocked", true},
        {"recent_cutoff", time(NULL) - RECENT_OUTPUT_ZONE}
      };
      res = m_http_client.json_rpc("get_output_histogram", req_params);
      THROW_WALLET_EXCEPTION_IF(res["status"].get<std::string_view>() == rpc::STATUS_BUSY, error::daemon_busy, "get_output_histogram");
      THROW_WALLET_EXCEPTION_IF(res["status"].get<std::string_view>() != rpc::STATUS_OK, error::get_histogram_error, get_rpc_status(res["status"].get<std::string>()));
    }

    // if we want to segregate fake outs pre or post fork, get distribution
    std::unordered_map<uint64_t, std::pair<uint64_t, uint64_t>> segregation_limit;
    if (is_after_segregation_fork && (m_segregate_pre_fork_outputs || m_key_reuse_mitigation2))
    {
      cryptonote::rpc::GET_OUTPUT_DISTRIBUTION_BIN::request req_t{};
      cryptonote::rpc::GET_OUTPUT_DISTRIBUTION_BIN::response resp_t{};
      for(size_t idx: selected_transfers)
        req_t.amounts.push_back(m_transfers[idx].is_rct() ? 0 : m_transfers[idx].amount());
      std::sort(req_t.amounts.begin(), req_t.amounts.end());
      auto end = std::unique(req_t.amounts.begin(), req_t.amounts.end());
      req_t.amounts.resize(std::distance(req_t.amounts.begin(), end));
      uint64_t recent_output_blocks = RECENT_OUTPUT_DAYS * BLOCKS_PER_DAY;
      req_t.from_height = std::max<uint64_t>(segregation_fork_height, recent_output_blocks) - recent_output_blocks;
      req_t.to_height = segregation_fork_height + 1;
      req_t.cumulative = true;
      req_t.binary = true;
      req_t.compress = true;
      bool r = invoke_http<rpc::GET_OUTPUT_DISTRIBUTION_BIN>(req_t, resp_t);
      THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "transfer_selected");
      THROW_WALLET_EXCEPTION_IF(resp_t.status == rpc::STATUS_BUSY, error::daemon_busy, "get_output_distribution");
      THROW_WALLET_EXCEPTION_IF(resp_t.status != rpc::STATUS_OK, error::get_output_distribution, get_rpc_status(resp_t.status));

      // check we got all data
      for(size_t idx: selected_transfers)
      {
        const uint64_t amount = m_transfers[idx].is_rct() ? 0 : m_transfers[idx].amount();
        bool found = false;
        for (const auto &d: resp_t.distributions)
        {
          if (d.amount == amount)
          {
            THROW_WALLET_EXCEPTION_IF(d.data.start_height > segregation_fork_height, error::get_output_distribution, "Distribution start_height too high");
            THROW_WALLET_EXCEPTION_IF(segregation_fork_height - d.data.start_height >= d.data.distribution.size(), error::get_output_distribution, "Distribution size too small");
            THROW_WALLET_EXCEPTION_IF(segregation_fork_height - recent_output_blocks - d.data.start_height >= d.data.distribution.size(), error::get_output_distribution, "Distribution size too small");
            THROW_WALLET_EXCEPTION_IF(segregation_fork_height <= recent_output_blocks, error::wallet_internal_error, "Fork height too low");
            THROW_WALLET_EXCEPTION_IF(segregation_fork_height - recent_output_blocks < d.data.start_height, error::get_output_distribution, "Bad start height");
            uint64_t till_fork = d.data.distribution[segregation_fork_height - d.data.start_height];
            uint64_t recent = till_fork - d.data.distribution[segregation_fork_height - recent_output_blocks - d.data.start_height];
            segregation_limit[amount] = std::make_pair(till_fork, recent);
            found = true;
            break;
          }
        }
        THROW_WALLET_EXCEPTION_IF(!found, error::get_output_distribution, "Requested amount not found in response");
      }
    }

    // we ask for more, to have spares if some outputs are still locked
    size_t base_requested_outputs_count = (size_t)((fake_outputs_count + 1) * 1.5 + 1);
    LOG_PRINT_L2("base_requested_outputs_coun9t: " << base_requested_outputs_count);

    // generate output indices to request
    rpc::GET_OUTPUTS_BIN::request req{};
    decltype(req.outputs) get_outputs;

    std::unique_ptr<gamma_picker> gamma_native_picker, gamma_token_picker;

    if (has_rct_distribution)
    {
      if (native_offsets.size() > DEFAULT_TX_SPENDABLE_AGE_V17)
      {
        gamma_native_picker.reset(new gamma_picker(native_offsets));
      }
      if (token_offsets.size() > DEFAULT_TX_SPENDABLE_AGE_V17 && token_offsets.back() > 0)
      {
        gamma_token_picker.reset(new gamma_picker(token_offsets));
      }
    }

    size_t num_selected_transfers = 0;
    for(size_t idx: selected_transfers)
    {
      ++num_selected_transfers;
      const transfer_details &td = m_transfers[idx];
      const uint64_t amount = td.is_rct() ? 0 : td.amount();
      std::unordered_set<uint64_t> seen_indices;
      // request more for rct in base recent (locked) coinbases are picked, since they're locked for longer
      size_t requested_outputs_count = base_requested_outputs_count + (td.is_rct() ? MINED_MONEY_UNLOCK_WINDOW - DEFAULT_TX_SPENDABLE_AGE_V17 : 0);
      size_t start = get_outputs.size();
      bool use_histogram = amount != 0 || !has_rct_distribution;

      const bool output_is_pre_fork = td.m_block_height < segregation_fork_height;
      uint64_t num_outs = 0, num_recent_outs = 0;
      uint64_t num_post_fork_outs = 0;
      float pre_fork_num_out_ratio = 0.0f;
      float post_fork_num_out_ratio = 0.0f;

      if (is_after_segregation_fork && m_segregate_pre_fork_outputs && output_is_pre_fork)
      {
        num_outs = segregation_limit[amount].first;
        num_recent_outs = segregation_limit[amount].second;
      }
      else
      {
        // if there are just enough outputs to mix with, use all of them.
        // Eventually this should become impossible.
        for (const auto &he: res["histogram"])
        {
          if (he["amount"].get<uint64_t>() == amount)
          {
            LOG_PRINT_L2("Found " << print_money(amount) << ": " << he["total_instances"] << " total, "
                << he["unlocked_instances"] << " unlocked, " << he["recent_instances"] << " recent");
            num_outs = he["unlocked_instances"].get<uint64_t>();
            num_recent_outs = he["recent_instances"].get<uint64_t>();
            break;
          }
        }
        if (is_after_segregation_fork && m_key_reuse_mitigation2)
        {
          if (output_is_pre_fork)
          {
            if (is_shortly_after_segregation_fork)
            {
              pre_fork_num_out_ratio = 33.4/100.0f * (1.0f - RECENT_OUTPUT_RATIO);
            }
            else
            {
              pre_fork_num_out_ratio = 33.4/100.0f * (1.0f - RECENT_OUTPUT_RATIO);
              post_fork_num_out_ratio = 33.4/100.0f * (1.0f - RECENT_OUTPUT_RATIO);
            }
          }
          else
          {
            if (is_shortly_after_segregation_fork)
            {
            }
            else
            {
              post_fork_num_out_ratio = 67.8/100.0f * (1.0f - RECENT_OUTPUT_RATIO);
            }
          }
        }
        num_post_fork_outs = num_outs - segregation_limit[amount].first;
      }

      if (use_histogram)
      {
        LOG_PRINT_L1("" << num_outs << " unlocked outputs of size " << print_money(amount));
        THROW_WALLET_EXCEPTION_IF(num_outs == 0, error::wallet_internal_error,
            "histogram reports no unlocked outputs for " + boost::lexical_cast<std::string>(amount) + ", not even ours");
        THROW_WALLET_EXCEPTION_IF(num_recent_outs > num_outs, error::wallet_internal_error,
            "histogram reports more recent outs than outs for " + boost::lexical_cast<std::string>(amount));
      }
      else
      {
        const bool spending_token = td.is_zyphora();
        auto *picker = spending_token ? gamma_token_picker.get() : gamma_native_picker.get();
        THROW_WALLET_EXCEPTION_IF(!picker, error::wallet_internal_error, "No gamma picker for spend type");
        num_outs = picker->get_num_rct_outs();
        // num_outs comes from the offsets array but every rank in [0, num_outs)
        // is read out of the indices array: a daemon sending fewer indices than
        // the distribution claims would turn those reads out-of-range and leave
        // the picking loop with no exit, so the two lists must agree here.
        const auto& spend_indices = spending_token ? token_output_indices : native_output_indices;
        THROW_WALLET_EXCEPTION_IF(spend_indices.size() < num_outs, error::get_output_distribution,
            std::string("Daemon sent ") + (spending_token ? "token" : "native") +
            " output indices inconsistent with its output distribution");
        LOG_PRINT_L1("" << num_outs << " unlocked " << (spending_token ? "token" : "native") << " rct outputs");
        THROW_WALLET_EXCEPTION_IF(num_outs == 0, error::wallet_internal_error,
            "histogram reports no unlocked rct outputs, not even ours");
      }

      // Convenience ref to the per-type output_indices for the rct path (bucket rank → real global index).
      const std::vector<uint64_t> &bucket_indices = !use_histogram && td.is_zyphora()
          ? token_output_indices : native_output_indices;

      // how many fake outs to draw on a pre-fork distribution
      size_t pre_fork_outputs_count = requested_outputs_count * pre_fork_num_out_ratio;
      size_t post_fork_outputs_count = requested_outputs_count * post_fork_num_out_ratio;
      // how many fake outs to draw otherwise
      size_t normal_output_count = requested_outputs_count - pre_fork_outputs_count - post_fork_outputs_count;

      size_t recent_outputs_count = 0;
      if (use_histogram)
      {
        // X% of those outs are to be taken from recent outputs
        recent_outputs_count = normal_output_count * RECENT_OUTPUT_RATIO;
        if (recent_outputs_count == 0)
          recent_outputs_count = 1; // ensure we have at least one, if possible
        if (recent_outputs_count > num_recent_outs)
          recent_outputs_count = num_recent_outs;
        if (td.m_global_output_index >= num_outs - num_recent_outs && recent_outputs_count > 0)
          --recent_outputs_count; // if the real out is recent, pick one less recent fake out
      }
      LOG_PRINT_L1("Fake output makeup: " << requested_outputs_count << " requested: " << recent_outputs_count << " recent, " <<
          pre_fork_outputs_count << " pre-fork, " << post_fork_outputs_count << " post-fork, " <<
          (requested_outputs_count - recent_outputs_count - pre_fork_outputs_count - post_fork_outputs_count) << " full-chain");

      uint64_t num_found = 0;

      // if we have a known ring, use it — but skip seeding when direct enumeration will be used,
      // since the enumeration pushes all available outputs anyway and seeding would over-count,
      // breaking the base offset for subsequent transfers.
      const bool will_use_direct_enum = (num_outs <= requested_outputs_count);
      if (!will_use_direct_enum && td.m_key_image_known && !td.m_key_image_partial)
      {
        std::vector<uint64_t> ring;
        if (get_ring(get_ringdb_key(), td.m_key_image, ring))
        {
          MINFO("This output has a known ring, reusing (size " << ring.size() << ")");
          THROW_WALLET_EXCEPTION_IF(ring.size() > fake_outputs_count + 1, error::wallet_internal_error,
              "An output in this transaction was previously spent on another chain with ring size " +
              std::to_string(ring.size()) + ", it cannot be spent now with ring size " +
              std::to_string(fake_outputs_count + 1) + " as it is smaller: use a higher ring size");
          bool own_found = false;
          // For the rct path, num_outs is a bucket count; compare against the last spendable real index.
          const uint64_t ring_bound = (!use_histogram && !bucket_indices.empty())
              ? bucket_indices[num_outs - 1] : num_outs - 1;
          for (const auto &out: ring)
          {
            MINFO("Ring has output " << out);
            if (out <= ring_bound)
            {
              MINFO("Using it");
              get_outputs.push_back({amount, out});
              ++num_found;
              seen_indices.emplace(out);
              if (out == td.m_global_output_index)
              {
                MINFO("This is the real output");
                own_found = true;
              }
            }
            else
            {
              MINFO("Ignoring output " << out << ", too recent");
            }
          }
          THROW_WALLET_EXCEPTION_IF(!own_found, error::wallet_internal_error,
              "Known ring does not include the spent output: " + std::to_string(td.m_global_output_index));
        }
      }

      if (num_outs <= requested_outputs_count)
      {
        if (!use_histogram && !bucket_indices.empty())
        {
          // rct path: translate bucket ranks to real global indices
          for (uint64_t i = 0; i < num_outs; i++)
            get_outputs.push_back({amount, bucket_indices[i]});
          for (uint64_t i = num_outs; i < requested_outputs_count; ++i)
            get_outputs.push_back({amount, bucket_indices[num_outs - 1]});
        }
        else
        {
          for (uint64_t i = 0; i < num_outs; i++)
            get_outputs.push_back({amount, i});
          for (uint64_t i = num_outs; i < requested_outputs_count; ++i)
            get_outputs.push_back({amount, num_outs - 1});
        }
      }
      else
      {
        // start with real one
        if (num_found == 0)
        {
          num_found = 1;
          seen_indices.emplace(td.m_global_output_index);
          get_outputs.push_back({amount, td.m_global_output_index});
          LOG_PRINT_L1("Selecting real output: " << td.m_global_output_index << " for " << print_money(amount));
        }

        std::unordered_map<const char*, std::set<uint64_t>> picks;

        // while we still need more mixins
        uint64_t num_usable_outs = num_outs;
        bool allow_blackballed_or_blacklisted = false;
        MDEBUG("Starting gamma picking with " << num_outs << ", num_usable_outs " << num_usable_outs
            << ", requested_outputs_count " << requested_outputs_count);
        while (num_found < requested_outputs_count)
        {
          // if we've gone through every possible output, we've gotten all we can
          if (seen_indices.size() == num_usable_outs)
          {
            // there is a first pass which rejects blackballed/listed outputs, then a second pass
            // which allows them if we don't have enough non blackballed/list outputs to reach
            // the required amount of outputs (since consensus does not care about blackballed/listed
            // outputs, we still need to reach the minimum ring size)
            if (allow_blackballed_or_blacklisted)
              break;
            MINFO("Not enough output not marked as spent, we'll allow outputs marked as spent and outputs with known destinations and amounts");
            allow_blackballed_or_blacklisted = true;
            num_usable_outs = num_outs;
          }

          // get a random output index from the DB.  If we've already seen it,
          // return to the top of the loop and try again, otherwise add it to the
          // list of output indices we've seen.

          uint64_t i;
          const char *type = "";
          if (amount == 0 && has_rct_distribution)
          {
            // Use the per-type gamma picker; translate bucket rank → real global index via output_indices.
            const bool spending_token = td.is_zyphora();
            auto *picker  = spending_token ? gamma_token_picker.get()  : gamma_native_picker.get();
            const auto &indices = spending_token ? token_output_indices : native_output_indices;
            THROW_WALLET_EXCEPTION_IF(!picker, error::wallet_internal_error, "No gamma picker for spend type");
            // pick() legitimately returns uint64_t::max() now and then (gamma
            // tail, empty blocks), so retries are expected -- but they must be
            // bounded, or a daemon-supplied distribution whose mass lies
            // outside the translatable range spins this loop forever.
            uint64_t rank;
            size_t pick_attempts = 0;
            do
            {
              THROW_WALLET_EXCEPTION_IF(++pick_attempts > 10000, error::get_output_distribution,
                  "Failed to pick a decoy from the daemon's output distribution");
              rank = picker->pick();
            } while (rank >= indices.size());

            i = indices[rank];
            type = spending_token ? "token-gamma" : "native-gamma";
          }
          else if (num_found - 1 < recent_outputs_count) // -1 to account for the real one we seeded with
          {
            // triangular distribution over [a,b) with a=0, mode c=b=up_index_limit
            uint64_t r = crypto::rand<uint64_t>() % ((uint64_t)1 << 53);
            double frac = std::sqrt((double)r / ((uint64_t)1 << 53));
            i = (uint64_t)(frac*num_recent_outs) + num_outs - num_recent_outs;
            // just in case rounding up to 1 occurs after calc
            if (i == num_outs)
              --i;
            type = "recent";
          }
          else if (num_found -1 < recent_outputs_count + pre_fork_outputs_count)
          {
            // triangular distribution over [a,b) with a=0, mode c=b=up_index_limit
            uint64_t r = crypto::rand<uint64_t>() % ((uint64_t)1 << 53);
            double frac = std::sqrt((double)r / ((uint64_t)1 << 53));
            i = (uint64_t)(frac*segregation_limit[amount].first);
            // just in case rounding up to 1 occurs after calc
            if (i == num_outs)
              --i;
            type = " pre-fork";
          }
          else if (num_found -1 < recent_outputs_count + pre_fork_outputs_count + post_fork_outputs_count)
          {
            // triangular distribution over [a,b) with a=0, mode c=b=up_index_limit
            uint64_t r = crypto::rand<uint64_t>() % ((uint64_t)1 << 53);
            double frac = std::sqrt((double)r / ((uint64_t)1 << 53));
            i = (uint64_t)(frac*num_post_fork_outs) + segregation_limit[amount].first;
            // just in case rounding up to 1 occurs after calc
            if (i == num_post_fork_outs+segregation_limit[amount].first)
              --i;
            type = "post-fork";
          }
          else
          {
            // triangular distribution over [a,b) with a=0, mode c=b=up_index_limit
            uint64_t r = crypto::rand<uint64_t>() % ((uint64_t)1 << 53);
            double frac = std::sqrt((double)r / ((uint64_t)1 << 53));
            i = (uint64_t)(frac*num_outs);
            // just in case rounding up to 1 occurs after calc
            if (i == num_outs)
              --i;
            type = "triangular";
          }

          if (seen_indices.count(i))
            continue;
          if (!allow_blackballed_or_blacklisted)
          {
            if (is_output_blackballed(std::make_pair(amount, i)) ||
                std::binary_search(output_blacklist.begin(), output_blacklist.end(), i))
            {
              --num_usable_outs;
              continue;
            }
          }
          seen_indices.emplace(i);

          picks[type].insert(i);
          get_outputs.push_back({amount, i});
          ++num_found;
          MDEBUG("picked " << i << ", " << num_found << " now picked");
        }

        if (LOG_ENABLED(Debug))
        {
          for (const auto &pick: picks)
          {
            std::string outputs;
            for (const auto& out : pick.second)
              outputs += " " + std::to_string(out);
            MDEBUG("picking " << pick.first << " outputs:" << outputs);
          }
        }

        // if we had enough unusable outputs, we might fall off here and still
        // have too few outputs, so we stuff with one to keep counts good, and
        // we'll error out later
        while (num_found < requested_outputs_count)
        {
          get_outputs.push_back({amount, 0});
          ++num_found;
        }
      }

      // sort the subsection, to ensure the daemon doesn't know which output is ours
      std::sort(get_outputs.begin() + start, get_outputs.end(),
          [](const auto& a, const auto& b) { return a.index < b.index; });
    }


    if (ELPP->vRegistry()->allowed(el::Level::Debug, BELDEX_DEFAULT_LOG_CATEGORY))
    {
      std::map<uint64_t, std::set<uint64_t>> outs;
      for (const auto &i: get_outputs)
        outs[i.amount].insert(i.index);
      if (LOG_ENABLED(Debug))
      {
        for (const auto &o: outs)
        {
          std::string outputs;
          for (const auto& out : o.second)
            outputs += " " + std::to_string(out);
          MDEBUG("asking for outputs with amount " << print_money(o.first) << ":" << outputs);
        }
      }
    }

    req.get_txid = false;

    // Split out requests into MAX_COUNT if we are requesting more than that; otherwise we run into
    // problems when using a public node (which only allows MAX_COUNT per request).
    std::vector<rpc::GET_OUTPUTS_BIN::outkey> got_outs;
    got_outs.reserve(get_outputs.size());
    for (auto it = get_outputs.begin(); it != get_outputs.end(); )
    {
      auto count = std::min<size_t>(std::distance(it, get_outputs.end()), rpc::GET_OUTPUTS_BIN::MAX_COUNT);
      req.outputs.clear();
      req.outputs.reserve(count);
      req.outputs.insert(req.outputs.end(), it, it + count);
      // get the keys for those
      rpc::GET_OUTPUTS_BIN::response daemon_resp{};
      bool r = invoke_http<rpc::GET_OUTPUTS_BIN>(req, daemon_resp);
      THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_outs.bin");
      THROW_WALLET_EXCEPTION_IF(daemon_resp.status == rpc::STATUS_BUSY, error::daemon_busy, "get_outs.bin");
      THROW_WALLET_EXCEPTION_IF(daemon_resp.status != rpc::STATUS_OK, error::get_outs_error, get_rpc_status(daemon_resp.status));
      THROW_WALLET_EXCEPTION_IF(daemon_resp.outs.size() != req.outputs.size(), error::wallet_internal_error,
        "daemon returned wrong response for get_outs.bin, wrong amounts count = " +
        std::to_string(daemon_resp.outs.size()) + ", expected " +  std::to_string(req.outputs.size()));

      LOG_PRINT_L2("Received " << daemon_resp.outs.size() << " outputs from daemon");
      for (auto& out : daemon_resp.outs)
        got_outs.push_back(std::move(out));

      it += count;
    }

    std::unordered_map<uint64_t, uint64_t> scanty_outs;
    size_t base = 0;
    outs.reserve(num_selected_transfers);
    for(size_t idx: selected_transfers)
    {
      const transfer_details &td = m_transfers[idx];
      size_t requested_outputs_count = base_requested_outputs_count + (td.is_rct() ? MINED_MONEY_UNLOCK_WINDOW - DEFAULT_TX_SPENDABLE_AGE_V17 : 0);
      outs.push_back(std::vector<get_outs_entry>());
      outs.back().reserve(fake_outputs_count + 1);

      // HF22: For ZY outputs the commitment is C = amount*T + mask*G
      // (T = blinded_token_id), stored directly in amount_commitment. For BDX
      // use the standard formula.
      const rct::key mask = td.is_zyphora()
          ? rct::pk2rct(var::get<cryptonote::tx_out_zyphora>(
                td.m_tx.vout[td.m_internal_output_index].target).amount_commitment)
          : (td.is_rct() ? rct::commit(td.amount(), td.m_mask)
                         : rct::zeroCommit(td.amount()));

      // The public key used in the ring: stealth_address for ZY, .key for BDX.
      const crypto::public_key real_out_key = td.get_public_key();

      // The real output's own blinded token id (null for native outputs).
      const crypto::token_id real_out_blinded_token_id = td.is_zyphora()
          ? var::get<cryptonote::tx_out_zyphora>(
                td.m_tx.vout[td.m_internal_output_index].target).blinded_token_id
          : crypto::null_tid;

      // make sure the real outputs we asked for are really included, along
      // with the correct key, mask and blinded token id: this guards against
      // an active attack where the node sends dummy data for all outputs, and
      // we then send the real one, which the node can then tell from the fake
      // outputs, as it has different data than the dummy data it had sent
      // earlier. The blinded token id must be checked too: it goes into the
      // ZY_sig ring (ring_T), and the real member's is taken from our own
      // copy, so a node lying only about that field could otherwise single
      // out the real input. It is null_tid for native outputs on both sides.
      bool real_out_found = false;
      for (size_t n = 0; n < requested_outputs_count; ++n)
      {
        size_t i = base + n;
        if (get_outputs[i].index == td.m_global_output_index)
          if (got_outs[i].key == real_out_key)  // handles both txout_to_key and tx_out_zyphora
            if (got_outs[i].mask == mask)
              if (got_outs[i].blinded_token_id == real_out_blinded_token_id)
              {
                real_out_found = true;
                break;
              }
      }
      THROW_WALLET_EXCEPTION_IF(!real_out_found, error::wallet_internal_error,
          "Daemon response did not include the requested real output");

      // pick real out first (it will be sorted when done)
      outs.back().push_back(std::make_tuple(td.m_global_output_index, real_out_key, mask, real_out_blinded_token_id));

      // then pick outs from an existing ring, if any
      if (td.m_key_image_known && !td.m_key_image_partial)
      {
        std::vector<uint64_t> ring;
        if (get_ring(get_ringdb_key(), td.m_key_image, ring))
        {
          for (uint64_t out: ring)
          {
            if (out == td.m_global_output_index)
              continue; // the real output is already added above

            // A saved ring member is a real global output index. On the rct
            // path the per-type output count is a bucket count, not an index
            // bound, so the two are not comparable; using it as a bound would
            // drop every saved member past that count and silently rebuild the
            // ring with fresh decoys, and re-spending the key image would then
            // expose the real input by intersecting the two rings. Reuse the
            // member iff it is one of the outputs we actually requested for
            // this input -- the request was seeded from this same saved ring.
            // A member we did not request, or cannot use, is an error (below).
            bool reused = false;
            for (size_t o = 0; o < requested_outputs_count; ++o)
            {
              size_t i = base + o;
              if (get_outputs[i].index == out)
              {
                LOG_PRINT_L2("Index " << i << "/" << requested_outputs_count << ": idx " << get_outputs[i].index << " (real " << td.m_global_output_index << "), unlocked " << got_outs[i].unlocked << ", key " << got_outs[i].key << " (from existing ring)");
                reused = tx_add_fake_output(outs, get_outputs[i].index, got_outs[i].key, got_outs[i].mask, td.m_global_output_index, got_outs[i].unlocked, got_outs[i].blinded_token_id);
                break;
              }
            }
            // A saved member that was not returned or is rejected (e.g. locked
            // after a reorg) must not be replaced by a fresh decoy: a second,
            // different ring for this key image would reveal the real input.
            THROW_WALLET_EXCEPTION_IF(!reused, error::wallet_internal_error,
                "Cannot reuse the saved ring for an output being spent: ring member " + std::to_string(out) +
                " is not available (not returned by the daemon, still locked, or invalid) try again later.");
          }
        }
      }

      // then pick others in random order till we reach the required number
      // since we use an equiprobable pick here, we don't upset the triangular distribution
      std::vector<size_t> order;
      order.resize(requested_outputs_count);
      for (size_t n = 0; n < order.size(); ++n)
        order[n] = n;
      std::shuffle(order.begin(), order.end(), crypto::random_device{});

      LOG_PRINT_L2("Looking for " << (fake_outputs_count+1) << " outputs of size " << print_money(td.is_rct() ? 0 : td.amount()));
      for (size_t o = 0; o < requested_outputs_count && outs.back().size() < fake_outputs_count + 1; ++o)
      {
        size_t i = base + order[o];
        LOG_PRINT_L2("Index " << i << "/" << requested_outputs_count << ": idx " << get_outputs[i].index << " (real " << td.m_global_output_index << "), unlocked " << got_outs[i].unlocked << ", key " << got_outs[i].key);
        tx_add_fake_output(outs, get_outputs[i].index, got_outs[i].key, got_outs[i].mask, td.m_global_output_index, got_outs[i].unlocked, got_outs[i].blinded_token_id);
      }
      if (outs.back().size() < fake_outputs_count + 1)
      {
        scanty_outs[td.is_rct() ? 0 : td.amount()] = outs.back().size();
      }
      else
      {
        // sort the subsection, so any spares are reset in order
        std::sort(outs.back().begin(), outs.back().end(), [](const get_outs_entry &a, const get_outs_entry &b) { return std::get<0>(a) < std::get<0>(b); });
      }
      base += requested_outputs_count;
    }
    THROW_WALLET_EXCEPTION_IF(!scanty_outs.empty(), error::not_enough_outs_to_mix, scanty_outs, fake_outputs_count);
  }
  else
  {
    for (size_t idx: selected_transfers)
    {
      const transfer_details &td = m_transfers[idx];
      std::vector<get_outs_entry> v;
      // HF22: ZY outputs use stored amount_commitment; BDX uses standard formula.
      const rct::key mask = td.is_zyphora()
          ? rct::pk2rct(var::get<cryptonote::tx_out_zyphora>(
                td.m_tx.vout[td.m_internal_output_index].target).amount_commitment)
          : (td.is_rct() ? rct::commit(td.amount(), td.m_mask)
                         : rct::zeroCommit(td.amount()));
      const crypto::token_id blinded_token_id = td.is_zyphora()
          ? var::get<cryptonote::tx_out_zyphora>(
                td.m_tx.vout[td.m_internal_output_index].target).blinded_token_id
          : crypto::null_tid;
      v.push_back(std::make_tuple(td.m_global_output_index, td.get_public_key(), mask, blinded_token_id));
      outs.push_back(v);
    }
  }

  // save those outs in the ringdb for reuse
  for (size_t i = 0; i < selected_transfers.size(); ++i)
  {
    const size_t idx = selected_transfers[i];
    THROW_WALLET_EXCEPTION_IF(idx >= m_transfers.size(), error::wallet_internal_error, "selected_transfers entry out of range");
    const transfer_details &td = m_transfers[idx];
    std::vector<uint64_t> ring;
    ring.reserve(outs[i].size());
    for (const auto &e: outs[i])
      ring.push_back(std::get<0>(e));
    if (!set_ring(td.m_key_image, ring, false))
      MERROR("Failed to set ring for " << td.m_key_image);
  }
}

void wallet2::transfer_selected_rct(std::vector<cryptonote::tx_destination_entry> dsts, const std::vector<size_t>& selected_transfers, size_t fake_outputs_count,
  std::vector<std::vector<tools::wallet2::get_outs_entry>> &outs,
  uint64_t unlock_time, uint64_t fee, const std::vector<uint8_t>& extra, cryptonote::transaction& tx, pending_tx &ptx, const rct::RCTConfig &rct_config, const beldex_construct_tx_params &tx_params)
{
  // throw if attempting a transaction with no destinations
  THROW_WALLET_EXCEPTION_IF(dsts.empty(), error::zero_destination);

  uint64_t upper_transaction_weight_limit = get_upper_transaction_weight_limit();
  uint64_t needed_money = fee;
  std::unordered_map<crypto::token_id, uint64_t> needed_tokens;
  const bool is_token_burn_tx = tx_params.tx_type == txtype::burn_token;

  LOG_PRINT_L2("transfer_selected_rct: starting with fee " << print_money (needed_money));
  LOG_PRINT_L2("selected transfers: " << strjoin(selected_transfers, " "));

  // calculate total amount being sent to all destinations
  // throw if total amount overflows uint64_t
  if(tx_params.tx_type == txtype::register_privacy_token)
  {
    for(auto& dt: dsts)
    {
      THROW_WALLET_EXCEPTION_IF(0 == dt.amount && !dt.is_zyphora(), error::zero_destination);
      if(!dt.is_zyphora())
      {
        needed_money += dt.amount;
        LOG_PRINT_L2("transfer: adding native " << print_money(dt.amount) << ", for a total of " << print_money(needed_money));
        THROW_WALLET_EXCEPTION_IF(needed_money < dt.amount, error::tx_sum_overflow, dsts, fee, m_nettype);
      }
    }
  }
  else if (tx_params.tx_type == txtype::mint_token)
  {
    for (auto& dt : dsts)
    {
      THROW_WALLET_EXCEPTION_IF(!dt.is_zyphora(), error::wallet_internal_error, "mint_token transactions must only contain token destinations");
    }
  }
  else
  {
    for(auto& dt: dsts)
    {
      THROW_WALLET_EXCEPTION_IF(0 == dt.amount && tx_params.tx_type != txtype::beldex_name_system && tx_params.tx_type != txtype::coin_burn && tx_params.tx_type != txtype::update_token && tx_params.tx_type != txtype::burn_token, error::zero_destination);
      if(!dt.is_zyphora())
      {
        needed_money += dt.amount;
        LOG_PRINT_L2("transfer: adding " << print_money(dt.amount) << ", for a total of " << print_money (needed_money));
        THROW_WALLET_EXCEPTION_IF(needed_money < dt.amount, error::tx_sum_overflow, dsts, fee, m_nettype);
      }
      else
      {
        needed_tokens[dt.token_id] += dt.amount;
        LOG_PRINT_L2("transfer: adding for token " << dt.token_id << ": " << print_money(dt.amount) << ", for a total of " << print_money (needed_tokens[dt.token_id]) );
        THROW_WALLET_EXCEPTION_IF(needed_tokens[dt.token_id] < dt.amount, error::tx_sum_overflow, dsts, fee, m_nettype);
      }

    }
  }

  if (is_token_burn_tx)
  {
    needed_tokens[tx_params.burn_token_id] += tx_params.burn_token_amount;
    THROW_WALLET_EXCEPTION_IF(needed_tokens[tx_params.burn_token_id] < tx_params.burn_token_amount,
        error::tx_sum_overflow, dsts, fee, m_nettype);
  }

  // if this is a multisig wallet, create a list of multisig signers we can use
  std::deque<crypto::public_key> multisig_signers;
  size_t n_multisig_txes = 0;
  std::vector<std::unordered_set<crypto::public_key>> ignore_sets;
  if (m_multisig && !m_transfers.empty())
  {
    const crypto::public_key local_signer = get_multisig_signer_public_key();
    size_t n_available_signers = 1;

    // At this step we need to define set of participants available for signature,
    // i.e. those of them who exchanged with multisig info's
    for (const crypto::public_key &signer: m_multisig_signers)
    {
      if (signer == local_signer)
        continue;
      for (const auto &i: m_transfers[0].m_multisig_info)
      {
        if (i.m_signer == signer)
        {
          multisig_signers.push_back(signer);
          ++n_available_signers;
          break;
        }
      }
    }
    // n_available_signers includes the transaction creator, but multisig_signers doesn't
    MDEBUG("We can use " << n_available_signers << "/" << m_multisig_signers.size() <<  " other signers");
    THROW_WALLET_EXCEPTION_IF(n_available_signers < m_multisig_threshold, error::multisig_import_needed);
    if (n_available_signers > m_multisig_threshold)
    {
      // If there more potential signers (those who exchanged with multisig info)
      // than threshold needed some of them should be skipped since we don't know
      // who will sign tx and who won't. Hence we don't contribute their LR pairs to the signature.

      // We create as many transactions as many combinations of excluded signers may be.
      // For example, if we have 2/4 wallet and wallets are: A, B, C and D. Let A be
      // transaction creator, so we need just 1 signature from set of B, C, D.
      // Using "excluding" logic here we have to exclude 2-of-3 wallets. Combinations go as follows:
      // BC, BD, and CD. We save these sets to use later and counting the number of required txs.
      tools::Combinator<crypto::public_key> c(std::vector<crypto::public_key>(multisig_signers.begin(), multisig_signers.end()));
      auto ignore_combinations = c.combine(multisig_signers.size() + 1 - m_multisig_threshold);
      for (const auto& combination: ignore_combinations)
      {
        ignore_sets.push_back(std::unordered_set<crypto::public_key>(combination.begin(), combination.end()));
      }

      n_multisig_txes = ignore_sets.size();
    }
    else
    {
      // If we have exact count of signers just to fit in threshold we don't exclude anyone and create 1 transaction
      n_multisig_txes = 1;
    }
    MDEBUG("We will create " << n_multisig_txes << " txes");
  }

  uint64_t found_money = 0;
  std::unordered_map<crypto::token_id, uint64_t> found_tokens;

  uint32_t subaddr_account = 0;
  bool has_rct = false;
  for (size_t i = 0; i < selected_transfers.size(); i++)
  {
    size_t transfer_idx        = selected_transfers[i];
    transfer_details const &td = m_transfers[transfer_idx];
    has_rct                   |= td.is_rct();

    if(!td.is_zyphora())
      found_money += td.amount();
    else
      found_tokens[td.get_token_id()] += td.amount();

    if (i == 0)
      subaddr_account = m_transfers[transfer_idx].m_subaddr_index.major;
    else
      THROW_WALLET_EXCEPTION_IF(subaddr_account != m_transfers[transfer_idx].m_subaddr_index.major, error::wallet_internal_error, "the tx uses funds from multiple accounts");
  }
  const uint64_t found_burn_token = is_token_burn_tx ? found_tokens[tx_params.burn_token_id] : 0;
  THROW_WALLET_EXCEPTION_IF(is_token_burn_tx && found_burn_token < tx_params.burn_token_amount, error::wallet_internal_error,
      "burn_token transaction token inputs must cover the burn amount");

  LOG_PRINT_L2("wanted " << print_money(needed_money) << ", found " << print_money(found_money) << ", fee " << print_money(fee));
  THROW_WALLET_EXCEPTION_IF(found_money < needed_money, error::not_enough_unlocked_money, found_money, needed_money - fee, fee);

  LOG_PRINT_L2("wanted tokens:");
  for (const auto& [token_id, required_amount] : needed_tokens){
    const uint64_t found_amount = found_tokens[token_id];
    LOG_PRINT_L2("wanted token_id " << token_id << ": " << print_money(found_amount));
    THROW_WALLET_EXCEPTION_IF(found_amount < required_amount, error::not_enough_unlocked_money,
        found_amount, required_amount, 0);
  }
  if (outs.empty())
    get_outs(outs, selected_transfers, fake_outputs_count, has_rct); // may throw

  //prepare inputs
  LOG_PRINT_L2("preparing outputs");
  size_t i = 0, out_index = 0;
  std::vector<cryptonote::tx_source_entry> sources;
  std::unordered_set<rct::key> used_L;
  for(size_t idx: selected_transfers)
  {
    sources.resize(sources.size()+1);
    cryptonote::tx_source_entry& src = sources.back();
    const transfer_details& td = m_transfers[idx];
    src.amount = td.amount();
    src.rct = td.is_rct();
    //paste mixin transaction

    THROW_WALLET_EXCEPTION_IF(outs.size() < out_index + 1 ,  error::wallet_internal_error, "outs.size() < out_index + 1");
    THROW_WALLET_EXCEPTION_IF(outs[out_index].size() < fake_outputs_count ,  error::wallet_internal_error, "fake_outputs_count > random outputs found");

    typedef cryptonote::tx_source_entry::output_entry tx_output_entry;
    for (size_t n = 0; n < fake_outputs_count + 1; ++n)
    {
      tx_output_entry oe;
      oe.first = std::get<0>(outs[out_index][n]);
      oe.second.dest = rct::pk2rct(std::get<1>(outs[out_index][n]));
      oe.second.mask = std::get<2>(outs[out_index][n]);
      src.outputs.push_back(oe);
      src.ring_blinded_token_ids.push_back(std::get<3>(outs[out_index][n]));
    }
    ++i;

    //paste real transaction to the random index
    auto it_to_replace = std::find_if(src.outputs.begin(), src.outputs.end(), [&](const tx_output_entry& a)
    {
      return a.first == td.m_global_output_index;
    });
    THROW_WALLET_EXCEPTION_IF(it_to_replace == src.outputs.end(), error::wallet_internal_error,
        "real output not found");

    tx_output_entry real_oe;
    real_oe.first = td.m_global_output_index;
    real_oe.second.dest = rct::pk2rct(td.get_public_key());
    real_oe.second.mask = td.is_zyphora()
        ? rct::pk2rct(var::get<cryptonote::tx_out_zyphora>(
              td.m_tx.vout[td.m_internal_output_index].target).amount_commitment)
        : rct::commit(td.amount(), td.m_mask);
    const size_t real_output_pos = it_to_replace - src.outputs.begin();
    *it_to_replace = real_oe;
    src.ring_blinded_token_ids[real_output_pos] = td.is_zyphora()
        ? var::get<cryptonote::tx_out_zyphora>(
              td.m_tx.vout[td.m_internal_output_index].target).blinded_token_id
        : crypto::null_tid;
    src.real_out_tx_key = get_tx_pub_key_from_extra(td.m_tx, td.m_pk_index);
    src.real_out_additional_tx_keys = get_additional_tx_pub_keys_from_extra(td.m_tx);
    src.real_output = real_output_pos;
    src.real_output_in_tx_index = td.m_internal_output_index;
    src.mask = td.m_mask;
    src.token_id = td.m_token_id;
    src.token_mask = td.m_token_mask;
    if (m_multisig)
    {
      auto ignore_set = ignore_sets.empty() ? std::unordered_set<crypto::public_key>() : ignore_sets.front();
      src.multisig_kLRki = get_multisig_composite_kLRki(idx, ignore_set, used_L, used_L);
    }
    else
      src.multisig_kLRki = rct::multisig_kLRki({rct::zero(), rct::zero(), rct::zero(), rct::zero()});

    {
      std::string indexes;
      for (auto& out: src.outputs) { indexes += ' '; indexes += std::to_string(out.first); }
      LOG_PRINT_L0("amount=" << cryptonote::print_money(src.amount) << ", real_output=" <<src.real_output << ", real_output_in_tx_index=" << src.real_output_in_tx_index << ", indexes:" << indexes);
    }

    ++out_index;
  }
  LOG_PRINT_L2("outputs prepared");

  // we still keep a copy, since we want to keep dsts free of change for user feedback purposes
  std::vector<cryptonote::tx_destination_entry> splitted_dsts = dsts;
  cryptonote::tx_destination_entry change_dts                 = {};
  change_dts.amount                                           = found_money - needed_money;
  std::unordered_map<crypto::token_id, uint64_t> token_change;
  for (const auto& [token_id, found_amount] : found_tokens)
  {
    const uint64_t required_amount = needed_tokens[token_id];
    THROW_WALLET_EXCEPTION_IF(found_amount < required_amount, error::wallet_internal_error,
        "Token balance underflow while preparing change");
    const uint64_t change_amount = found_amount - required_amount;
    if (change_amount > 0)
      token_change.emplace(token_id, change_amount);
  }
  bool update_splitted_dsts                                   = true;
  const cryptonote::account_public_address change_addr        = get_subaddress({subaddr_account, 0});
  const bool change_is_subaddress                             = subaddr_account != 0;
  if (change_dts.amount == 0)
  {
    if (splitted_dsts.size() == 1 || tx.type == txtype::beldex_name_system || tx.type == txtype::coin_burn || tx.type == txtype::burn_token)
    {
      // If the change is 0, send it to a random address, to avoid confusing
      // the sender with a 0 amount output. We send a 0 amount in order to avoid
      // letting the destination be able to work out which of the inputs is the
      // real one in our rings

      LOG_PRINT_L2("generating dummy address for 0 change");
      cryptonote::account_base dummy;
      dummy.generate();
      LOG_PRINT_L2("generated dummy address for 0 change");
      change_dts.addr = dummy.get_keys().m_account_address;
    }
    else
    {
      update_splitted_dsts = false;
    }
  }
  else
  {
    change_dts.addr = change_addr;
    change_dts.is_subaddress = change_is_subaddress;
  }

  if (update_splitted_dsts)
  {
    // NOTE: If BNS, there's already a dummy destination entry in there that
    // we placed in (for fake calculating the TX fees and parts) that we
    // repurpose for change after the fact.
    if (tx_params.tx_type == txtype::beldex_name_system || tx_params.tx_type == txtype::coin_burn || tx_params.tx_type == txtype::burn_token)
    {
      assert(splitted_dsts.size() == 1);
      splitted_dsts.back() = change_dts;
      LOG_PRINT_L2("splitted_dsts size" << splitted_dsts.size());
    }
    else
    {
      splitted_dsts.push_back(change_dts);
    }
  }

  for (const auto& [token_id, change_amount] : token_change)
  {
    cryptonote::tx_destination_entry token_change_dts{};
    token_change_dts.addr = change_addr;
    token_change_dts.is_subaddress = change_is_subaddress;
    token_change_dts.amount = change_amount;
    token_change_dts.token_id = token_id;
    splitted_dsts.push_back(token_change_dts);
    LOG_PRINT_L2("Adding token change output for token " << token_id << ": " << print_money(change_amount));
  }

  if (tx_params.tx_type == txtype::burn_token && splitted_dsts.size() < 2)
  {
    // HF17+ requires at least 2 outputs for transfer-like txs. Token burns can
    // legitimately end up with only a single native change output, so append a
    // zero-value dummy native output to preserve the burn semantics while
    // satisfying the minimum output count.
    cryptonote::account_base dummy;
    dummy.generate();

    cryptonote::tx_destination_entry dummy_dts{};
    dummy_dts.addr = dummy.get_keys().m_account_address;
    dummy_dts.amount = 0;
    dummy_dts.is_subaddress = false;

    splitted_dsts.push_back(dummy_dts);
    LOG_PRINT_L2("Added dummy native output for burn_token to satisfy the HF17 two-output minimum");
  }

  // A single transaction may have at most TX_BULLETPROOF_PLUS_MAX_OUTPUTS
  // outputs in total (native and token together, change included), because the
  // bulletproof+ range proof can aggregate no more than that. Fail here, before
  // any proof is generated, with a clear message rather than letting rct
  // serialization reject the finished tx with an opaque error.
  const auto too_many_tx_outputs = [](size_t outputs) {
    return "Too many outputs for a single transaction: " + std::to_string(outputs) +
        " including change, the maximum is " + std::to_string(cryptonote::TX_BULLETPROOF_PLUS_MAX_OUTPUTS) +
        " (native and token together). Send to fewer recipients per transaction.";
  };
  THROW_WALLET_EXCEPTION_IF(splitted_dsts.size() > cryptonote::TX_BULLETPROOF_PLUS_MAX_OUTPUTS,
      error::wallet_internal_error, too_many_tx_outputs(splitted_dsts.size()));

  crypto::secret_key tx_key;
  std::vector<crypto::secret_key> additional_tx_keys;
  rct::multisig_out msout;
  LOG_PRINT_L2("constructing tx for " << sources.size() << " sources and " << splitted_dsts.size() << " destinations");
  auto sources_copy = sources;
  bool r = cryptonote::construct_tx_and_get_tx_key(
      m_account.get_keys(),
      m_subaddresses,
      sources,
      splitted_dsts,
      change_dts,
      extra,
      tx,
      unlock_time,
      tx_key,
      additional_tx_keys,
      rct_config,
      m_multisig ? &msout : nullptr,
      tx_params);

  LOG_PRINT_L2("constructed tx, r="<<r);
  THROW_WALLET_EXCEPTION_IF(!r, error::tx_not_constructed, sources, dsts, unlock_time, m_nettype);
  // Construction can add outputs of its own, so check the finished tx as well.
  THROW_WALLET_EXCEPTION_IF(tx.vout.size() > cryptonote::TX_BULLETPROOF_PLUS_MAX_OUTPUTS,
      error::wallet_internal_error, too_many_tx_outputs(tx.vout.size()));
  THROW_WALLET_EXCEPTION_IF(upper_transaction_weight_limit <= get_transaction_weight(tx), error::tx_too_big, tx, upper_transaction_weight_limit);

  // work out the permutation done on sources
  std::vector<size_t> ins_order;
  for (size_t n = 0; n < sources.size(); ++n)
  {
    for (size_t idx = 0; idx < sources_copy.size(); ++idx)
    {
      THROW_WALLET_EXCEPTION_IF((size_t)sources_copy[idx].real_output >= sources_copy[idx].outputs.size(),
          error::wallet_internal_error, "Invalid real_output");
      if (sources_copy[idx].outputs[sources_copy[idx].real_output].second.dest == sources[n].outputs[sources[n].real_output].second.dest)
        ins_order.push_back(idx);
    }
  }
  THROW_WALLET_EXCEPTION_IF(ins_order.size() != sources.size(), error::wallet_internal_error, "Failed to work out sources permutation");

  std::vector<wallet::multisig_sig> multisig_sigs;
  if (m_multisig)
  {
    auto ignore = ignore_sets.empty() ? std::unordered_set<crypto::public_key>() : ignore_sets.front();
    multisig_sigs.push_back({tx.rct_signatures, ignore, used_L, std::unordered_set<crypto::public_key>(), msout});

    if (m_multisig_threshold < m_multisig_signers.size())
    {
      const crypto::hash prefix_hash = cryptonote::get_transaction_prefix_hash(tx);

      // create the other versions, one for every other participant (the first one's already done above)
      for (size_t ignore_index = 1; ignore_index < ignore_sets.size(); ++ignore_index)
      {
        std::unordered_set<rct::key> new_used_L;
        size_t src_idx = 0;
        THROW_WALLET_EXCEPTION_IF(selected_transfers.size() != sources.size(), error::wallet_internal_error, "mismatched selected_transfers and sources sizes");
        for(size_t idx: selected_transfers)
        {
          cryptonote::tx_source_entry& src = sources_copy[src_idx];
          src.multisig_kLRki = get_multisig_composite_kLRki(idx, ignore_sets[ignore_index], used_L, new_used_L);
          ++src_idx;
        }

        LOG_PRINT_L2("Creating supplementary multisig transaction");
        cryptonote::transaction ms_tx;
        auto sources_copy_copy = sources_copy;

        bool r = cryptonote::construct_tx_with_tx_key(m_account.get_keys(),
                                                      m_subaddresses,
                                                      sources_copy_copy,
                                                      splitted_dsts,
                                                      change_dts,
                                                      extra,
                                                      ms_tx,
                                                      unlock_time,
                                                      tx_key,
                                                      additional_tx_keys,
                                                      rct_config,
                                                      &msout,
                                                      /*shuffle_outs*/ false,
                                                      tx_params);
        LOG_PRINT_L2("constructed tx, r="<<r);
        THROW_WALLET_EXCEPTION_IF(!r, error::tx_not_constructed, sources, splitted_dsts, unlock_time, m_nettype);
        THROW_WALLET_EXCEPTION_IF(upper_transaction_weight_limit <= get_transaction_weight(tx), error::tx_too_big, tx, upper_transaction_weight_limit);
        THROW_WALLET_EXCEPTION_IF(cryptonote::get_transaction_prefix_hash(ms_tx) != prefix_hash, error::wallet_internal_error, "Multisig txes do not share prefix");
        multisig_sigs.push_back({ms_tx.rct_signatures, ignore_sets[ignore_index], new_used_L, std::unordered_set<crypto::public_key>(), msout});

        ms_tx.rct_signatures = tx.rct_signatures;
        THROW_WALLET_EXCEPTION_IF(cryptonote::get_transaction_hash(ms_tx) != cryptonote::get_transaction_hash(tx), error::wallet_internal_error, "Multisig txes differ by more than the signatures");
      }
    }
  }

  LOG_PRINT_L2("gathering key images");
  std::ostringstream key_images;
  bool all_known_txin_type = std::all_of(tx.vin.begin(), tx.vin.end(), [&](const txin_v& s_e) -> bool
  {
    if (const auto* in = std::get_if<txin_to_key>(&s_e))
    {
      key_images << in->k_image << ' ';
      return true;
    }
    if (const auto* in_zy = std::get_if<txin_zy_input>(&s_e))
    {
      key_images << in_zy->k_image << ' ';
      return true;
    }
    return false;
  });
  THROW_WALLET_EXCEPTION_IF(!all_known_txin_type, error::unexpected_txin_type, tx);
  LOG_PRINT_L2("gathered key images");

  ptx = {};
  ptx.key_images = key_images.str();
  ptx.fee = fee;
  ptx.dust = 0;
  ptx.dust_added_to_fee = false;
  ptx.tx = tx;
  ptx.change_dts = change_dts;
  ptx.selected_transfers = selected_transfers;
  tools::apply_permutation(ins_order, ptx.selected_transfers);
  ptx.tx_key = tx_key;
  ptx.additional_tx_keys = additional_tx_keys;
  ptx.dests = dsts;
  ptx.multisig_sigs = multisig_sigs;
  ptx.construction_data.sources = sources_copy;
  ptx.construction_data.change_dts = change_dts;
  ptx.construction_data.splitted_dsts = splitted_dsts;
  ptx.construction_data.selected_transfers = ptx.selected_transfers;
  ptx.construction_data.extra = tx.extra;
  ptx.construction_data.unlock_time = unlock_time;
  ptx.construction_data.tx_type = tx_params.tx_type;
  ptx.construction_data.hf_version = tx_params.hf_version;
  ptx.construction_data.rct_config = {
    rct::RangeProofType::PaddedBulletproof,
    (tx_params.hf_version >= hf::hf20_bulletproof_plus)
        ? (use_fork_rules(cryptonote::feature::BULLETPROOF_PLUS, 0) ? 4 : 3)
        : (use_fork_rules(cryptonote::feature::CLSAG, 0) ? 3 : 2)
  };
  ptx.construction_data.dests = dsts;
  // record which subaddress indices are being used as inputs
  ptx.construction_data.subaddr_account = subaddr_account;
  ptx.construction_data.subaddr_indices.clear();
  for (size_t idx: selected_transfers)
    ptx.construction_data.subaddr_indices.insert(m_transfers[idx].m_subaddr_index.minor);
  LOG_PRINT_L2("transfer_selected_rct done");
}

std::vector<size_t> wallet2::pick_preferred_rct_inputs(uint64_t needed_money, uint32_t subaddr_account, const std::set<uint32_t> &subaddr_indices) const
{
  std::vector<size_t> picks;
  float current_output_relatdness = 1.0f;

  LOG_PRINT_L2("pick_preferred_rct_inputs: needed_money " << print_money(needed_money));

  // try to find a rct input of enough size
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details& td = m_transfers[i];
    if (!is_spent(td, false) && !td.m_frozen && td.is_rct() && td.amount() >= needed_money && is_transfer_unlocked(td) && td.m_subaddr_index.major == subaddr_account && subaddr_indices.count(td.m_subaddr_index.minor) == 1 && !td.is_zyphora())
    {
      if (td.amount() > m_ignore_outputs_above || td.amount() < m_ignore_outputs_below)
      {
        MDEBUG("Ignoring output " << i << " of amount " << print_money(td.amount()) << " which is outside prescribed range [" << print_money(m_ignore_outputs_below) << ", " << print_money(m_ignore_outputs_above) << "]");
        continue;
      }
      LOG_PRINT_L2("We can use " << i << " alone: " << print_money(td.amount()));
      picks.push_back(i);
      return picks;
    }
  }

  // then try to find two outputs
  // this could be made better by picking one of the outputs to be a small one, since those
  // are less useful since often below the needed money, so if one can be used in a pair,
  // it gets rid of it for the future
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details& td = m_transfers[i];
    if (!is_spent(td, false) && !td.m_frozen && !td.m_key_image_partial && td.is_rct() && is_transfer_unlocked(td) && td.m_subaddr_index.major == subaddr_account && subaddr_indices.count(td.m_subaddr_index.minor) == 1 && !td.is_zyphora())
    {
      if (td.amount() > m_ignore_outputs_above || td.amount() < m_ignore_outputs_below)
      {
        MDEBUG("Ignoring output " << i << " of amount " << print_money(td.amount()) << " which is outside prescribed range [" << print_money(m_ignore_outputs_below) << ", " << print_money(m_ignore_outputs_above) << "]");
        continue;
      }
      LOG_PRINT_L2("Considering input " << i << ", " << print_money(td.amount()));
      for (size_t j = i + 1; j < m_transfers.size(); ++j)
      {
        const transfer_details& td2 = m_transfers[j];
        if (td2.amount() > m_ignore_outputs_above || td2.amount() < m_ignore_outputs_below)
        {
          MDEBUG("Ignoring output " << j << " of amount " << print_money(td2.amount()) << " which is outside prescribed range [" << print_money(m_ignore_outputs_below) << ", " << print_money(m_ignore_outputs_above) << "]");
          continue;
        }
        if (!is_spent(td2, false) && !td2.m_frozen && !td.m_key_image_partial && td2.is_rct() && td.amount() + td2.amount() >= needed_money && is_transfer_unlocked(td2) && td2.m_subaddr_index == td.m_subaddr_index && !td.is_zyphora() && !td2.is_zyphora())
        {
          // update our picks if those outputs are less related than any we
          // already found. If the same, don't update, and oldest suitable outputs
          // will be used in preference.
          float relatedness = get_output_relatedness(td, td2);
          LOG_PRINT_L2("  with input " << j << ", " << print_money(td2.amount()) << ", relatedness " << relatedness);
          if (relatedness < current_output_relatdness)
          {
            // reset the current picks with those, and return them directly
            // if they're unrelated. If they are related, we'll end up returning
            // them if we find nothing better
            picks.clear();
            picks.push_back(i);
            picks.push_back(j);
            LOG_PRINT_L0("we could use " << i << " and " << j);
            if (relatedness == 0.0f)
              return picks;
            current_output_relatdness = relatedness;
          }
        }
      }
    }
  }

  return picks;
}
//----------------------------------------------------------------------------------------------------
std::unordered_map<crypto::token_id, std::vector<size_t>> wallet2::pick_preferred_rct_inputs_for_token(const std::unordered_map<crypto::token_id, uint64_t> &token_amounts, uint32_t subaddr_account, const std::set<uint32_t> &subaddr_indices) const
{
  std::unordered_map<crypto::token_id, std::vector<size_t>> token_picks;
  
  for (const auto& [token_id, needed_money] : token_amounts)
  {
    std::vector<size_t> picks;
    float current_output_relatdness = 1.0f;

    LOG_PRINT_L2("pick_preferred_rct_inputs_for_token: token_id " << token_id << ", needed_money " << print_money(needed_money));

    for (size_t i = 0; i < m_transfers.size(); ++i)
    {
      const transfer_details& td = m_transfers[i];
      if (!is_spent(td, false) && !td.m_frozen && td.is_rct() && td.m_token_id == token_id && td.amount() >= needed_money &&
          is_transfer_unlocked(td) && td.m_subaddr_index.major == subaddr_account && subaddr_indices.count(td.m_subaddr_index.minor) == 1)
      {
        if (td.amount() > m_ignore_outputs_above || td.amount() < m_ignore_outputs_below)
        {
          MDEBUG("Ignoring output " << i << " of amount " << print_money(td.amount()) << " which is outside prescribed range [" << print_money(m_ignore_outputs_below) << ", " << print_money(m_ignore_outputs_above) << "]");
          continue;
        }
        LOG_PRINT_L2("We can use token output " << i << " alone: " << print_money(td.amount()));
        picks.push_back(i);
        token_picks[token_id] = picks;
        break;
      }
    }

    if (!picks.empty())
      continue;

    for (size_t i = 0; i < m_transfers.size(); ++i)
    {
      const transfer_details& td = m_transfers[i];
      if (!is_spent(td, false) && !td.m_frozen && !td.m_key_image_partial && td.is_rct() && td.m_token_id == token_id &&
          is_transfer_unlocked(td) && td.m_subaddr_index.major == subaddr_account && subaddr_indices.count(td.m_subaddr_index.minor) == 1)
      {
        if (td.amount() > m_ignore_outputs_above || td.amount() < m_ignore_outputs_below)
        {
          MDEBUG("Ignoring output " << i << " of amount " << print_money(td.amount()) << " which is outside prescribed range [" << print_money(m_ignore_outputs_below) << ", " << print_money(m_ignore_outputs_above) << "]");
          continue;
        }
        LOG_PRINT_L2("Considering token input " << i << ", " << print_money(td.amount()));
        for (size_t j = i + 1; j < m_transfers.size(); ++j)
        {
          const transfer_details& td2 = m_transfers[j];
          if (td2.amount() > m_ignore_outputs_above || td2.amount() < m_ignore_outputs_below)
          {
            MDEBUG("Ignoring output " << j << " of amount " << print_money(td2.amount()) << " which is outside prescribed range [" << print_money(m_ignore_outputs_below) << ", " << print_money(m_ignore_outputs_above) << "]");
            continue;
          }
          if (!is_spent(td2, false) && !td2.m_frozen && !td2.m_key_image_partial && td2.is_rct() && td2.m_token_id == token_id &&
              td.amount() + td2.amount() >= needed_money && is_transfer_unlocked(td2) && td2.m_subaddr_index == td.m_subaddr_index)
          {
            float relatedness = get_output_relatedness(td, td2);
            LOG_PRINT_L2("  with token input " << j << ", " << print_money(td2.amount()) << ", relatedness " << relatedness);
            if (relatedness < current_output_relatdness)
            {
              picks.clear();
              picks.push_back(i);
              picks.push_back(j);
              LOG_PRINT_L0("we could use token outputs " << i << " and " << j);
              if (relatedness == 0.0f){
                token_picks[token_id] = picks;
                break;
              }
              current_output_relatdness = relatedness;
            }
          }
        }
        if (token_picks.count(token_id))
          break;
      }
      if (token_picks.count(token_id))
        break;
    }

    if (!token_picks.count(token_id))
      token_picks[token_id] = picks;
  }

  return token_picks;
}

bool wallet2::should_pick_a_second_output(size_t n_transfers, const std::vector<size_t> &unused_transfers_indices, const std::vector<size_t> &unused_dust_indices) const
{
  if (n_transfers > 1)
    return false;
  if (unused_dust_indices.empty() && unused_transfers_indices.empty())
    return false;
  // we want at least one free rct output to avoid a corner case where
  // we'd choose a non rct output which doesn't have enough "siblings"
  // value-wise on the chain, and thus can't be mixed
  bool found = false;
  for (auto i: unused_dust_indices)
  {
    if (m_transfers[i].is_rct())
    {
      found = true;
      break;
    }
  }
  if (!found) for (auto i: unused_transfers_indices)
  {
    if (m_transfers[i].is_rct())
    {
      found = true;
      break;
    }
  }
  if (!found)
    return false;
  return true;
}

std::vector<size_t> wallet2::get_only_rct(const std::vector<size_t> &unused_dust_indices, const std::vector<size_t> &unused_transfers_indices) const
{
  std::vector<size_t> indices;
  for (size_t n: unused_dust_indices)
    if (m_transfers[n].is_rct())
      indices.push_back(n);
  for (size_t n: unused_transfers_indices)
    if (m_transfers[n].is_rct())
      indices.push_back(n);
  return indices;
}

static uint32_t get_count_above(const std::vector<wallet2::transfer_details> &transfers, const std::vector<size_t> &indices, uint64_t threshold)
{
  uint32_t count = 0;
  for (size_t idx: indices)
    if (transfers[idx].amount() >= threshold)
      ++count;
  return count;
}

bool wallet2::light_wallet_login(bool &new_address)
{
  MDEBUG("Light wallet login request");
  m_light_wallet_connected = false;
  light_rpc::LOGIN::request request{};
  light_rpc::LOGIN::response response{};
  request.address = get_account().get_public_address_str(m_nettype);
  request.view_key = tools::type_to_hex(get_account().get_keys().m_view_secret_key);
  // Always create account if it doesn't exist.
  request.create_account = true;
  bool connected = invoke_http<light_rpc::LOGIN>(request, response);
  // MyMonero doesn't send any status message. OpenMonero does.
  m_light_wallet_connected  = connected && (response.status.empty() || response.status == "success");
  new_address = response.new_address;
  MDEBUG("Status: " << response.status);
  MDEBUG("Reason: " << response.reason);
  MDEBUG("New wallet: " << response.new_address);
  if(m_light_wallet_connected)
  {
    // Clear old data on successful login.
    // m_transfers.clear();
    // m_payments.clear();
    // m_unconfirmed_payments.clear();
  }
  return m_light_wallet_connected;
}

bool wallet2::light_wallet_import_wallet_request(light_rpc::IMPORT_WALLET_REQUEST::response &response)
{
  MDEBUG("Light wallet import wallet request");
  light_rpc::IMPORT_WALLET_REQUEST::request oreq{};
  oreq.address = get_account().get_public_address_str(m_nettype);
  oreq.view_key = tools::type_to_hex(get_account().get_keys().m_view_secret_key);
  bool r = invoke_http<light_rpc::IMPORT_WALLET_REQUEST>(oreq, response);
  THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "import_wallet_request");


  return true;
}

void wallet2::light_wallet_get_unspent_outs()
{
  MDEBUG("Getting unspent outs");

  light_rpc::GET_UNSPENT_OUTS::request oreq{};
  light_rpc::GET_UNSPENT_OUTS::response ores{};

  oreq.amount = "0";
  oreq.address = get_account().get_public_address_str(m_nettype);
  oreq.view_key = tools::type_to_hex(get_account().get_keys().m_view_secret_key);
  // openMonero specific
  oreq.dust_threshold = boost::lexical_cast<std::string>(::config::DEFAULT_DUST_THRESHOLD);
  // below are required by openMonero api - but are not used.
  oreq.mixin = 0;
  oreq.use_dust = true;


  bool r = invoke_http<light_rpc::GET_UNSPENT_OUTS>(oreq, ores);
  THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_unspent_outs");
  THROW_WALLET_EXCEPTION_IF(ores.status == "error", error::wallet_internal_error, ores.reason);

  m_light_wallet_per_kb_fee = ores.per_kb_fee;

  std::unordered_map<crypto::hash,bool> transfers_txs;
  for(const auto &t: m_transfers)
    transfers_txs.emplace(t.m_txid,t.m_spent);

  MDEBUG("FOUND " << ores.outputs.size() <<" outputs");

  // return if no outputs found
  if(ores.outputs.empty())
    return;

  // Clear old outputs
  m_transfers.clear();

  for (const auto &o: ores.outputs) {
    bool spent = false;
    bool add_transfer = true;
    crypto::key_image unspent_key_image;
    crypto::public_key tx_public_key{};
    THROW_WALLET_EXCEPTION_IF(o.tx_pub_key.size() != 64 || !oxenc::is_hex(o.tx_pub_key), error::wallet_internal_error, "Invalid tx_pub_key field");
    tools::hex_to_type(o.tx_pub_key, tx_public_key);

    for (const std::string &ski: o.spend_key_images) {
      spent = false;

      // Check if key image is ours
      THROW_WALLET_EXCEPTION_IF(ski.size() != 64 || !oxenc::is_hex(ski), error::wallet_internal_error, "Invalid key image");
      tools::hex_to_type(ski, unspent_key_image);
      if(light_wallet_key_image_is_ours(unspent_key_image, tx_public_key, o.index)){
        MTRACE("Output " << o.public_key << " is spent. Key image: " <<  ski);
        spent = true;
        break;
      } {
        MTRACE("Unspent output found. " << o.public_key);
      }
    }

    // Check if tx already exists in m_transfers.
    crypto::hash txid;
    crypto::public_key tx_pub_key;
    crypto::public_key public_key;
    THROW_WALLET_EXCEPTION_IF(o.tx_hash.size() != 64 || !oxenc::is_hex(o.tx_hash), error::wallet_internal_error, "Invalid tx_hash field");
    THROW_WALLET_EXCEPTION_IF(o.public_key.size() != 64 || !oxenc::is_hex(o.public_key), error::wallet_internal_error, "Invalid public_key field");
    THROW_WALLET_EXCEPTION_IF(o.tx_pub_key.size() != 64 || !oxenc::is_hex(o.tx_pub_key), error::wallet_internal_error, "Invalid tx_pub_key field");
    tools::hex_to_type(o.tx_hash, txid);
    tools::hex_to_type(o.public_key, public_key);
    tools::hex_to_type(o.tx_pub_key, tx_pub_key);

    for(auto &t: m_transfers){
      if(t.get_public_key() == public_key) {
        t.m_spent = spent;
        add_transfer = false;
        break;
      }
    }

    if(!add_transfer)
      continue;

    m_transfers.emplace_back();
    transfer_details& td = m_transfers.back();

    td.m_block_height = o.height;
    td.m_global_output_index = o.global_index;
    td.m_txid = txid;

    // Add to extra
    add_tx_extra<tx_extra_pub_key>(td.m_tx, tx_pub_key);

    td.m_key_image = unspent_key_image;
    td.m_key_image_known = !m_watch_only && !m_multisig;
    td.m_key_image_request = false;
    td.m_key_image_partial = m_multisig;
    td.m_amount = o.amount;
    td.m_pk_index = 0;
    td.m_internal_output_index = o.index;
    td.m_spent = spent;
    td.m_frozen = false;

    tx_out txout;
    txout.target = txout_to_key(public_key);
    txout.amount = td.m_amount;

    td.m_tx.vout.resize(td.m_internal_output_index + 1);
    td.m_tx.vout[td.m_internal_output_index] = txout;

    THROW_WALLET_EXCEPTION_IF(true, error::wallet_internal_error, "Light wallet multiple output unlock time not supported yet");

    // Add unlock time and coinbase bool got from get_address_txs api call
    std::unordered_map<crypto::hash,address_tx>::const_iterator found = m_light_wallet_address_txs.find(txid);
    THROW_WALLET_EXCEPTION_IF(found == m_light_wallet_address_txs.end(), error::wallet_internal_error, "Lightwallet: tx not found in m_light_wallet_address_txs");
    bool miner_tx = found->second.is_coinbase();
    td.m_tx.unlock_time = found->second.m_unlock_time;

    if (!o.rct.empty())
    {
      // Coinbase tx's
      if(miner_tx)
      {
        td.m_mask = rct::identity();
      }
      else
      {
        // rct txs
        // decrypt rct mask, calculate commit hash and compare against blockchain commit hash
        rct::key rct_commit;
        light_wallet_parse_rct_str(o.rct, tx_pub_key, td.m_internal_output_index, td.m_mask, rct_commit, true);
        bool valid_commit = (rct_commit == rct::commit(td.amount(), td.m_mask));
        if(!valid_commit)
        {
          MDEBUG("output index: " << o.global_index);
          MDEBUG("mask: " + tools::type_to_hex(td.m_mask));
          MDEBUG("calculated commit: " + tools::type_to_hex(rct::commit(td.amount(), td.m_mask)));
          MDEBUG("expected commit: " + tools::type_to_hex(rct_commit));
          MDEBUG("amount: " << td.amount());
        }
        THROW_WALLET_EXCEPTION_IF(!valid_commit, error::wallet_internal_error, "Lightwallet: rct commit hash mismatch!");
      }
      td.m_rct = true;
    }
    else
    {
      td.m_mask = rct::identity();
      td.m_rct = false;
    }
    if(!spent)
      set_unspent(m_transfers.size()-1);
    m_key_images[td.m_key_image] = m_transfers.size()-1;
    m_pub_keys[td.get_public_key()] = m_transfers.size()-1;
  }
}

bool wallet2::light_wallet_get_address_info(light_rpc::GET_ADDRESS_INFO::response &response)
{
  MTRACE(__FUNCTION__);

  light_rpc::GET_ADDRESS_INFO::request request{};

  request.address = get_account().get_public_address_str(m_nettype);
  request.view_key = tools::type_to_hex(get_account().get_keys().m_view_secret_key);
  bool r = invoke_http<light_rpc::GET_ADDRESS_INFO>(request, response);
  THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_address_info");
  // TODO: Validate result
  return true;
}

void wallet2::light_wallet_get_address_txs()
{
  MDEBUG("Refreshing light wallet");

  light_rpc::GET_ADDRESS_TXS::request ireq{};
  light_rpc::GET_ADDRESS_TXS::response ires{};

  ireq.address = get_account().get_public_address_str(m_nettype);
  ireq.view_key = tools::type_to_hex(get_account().get_keys().m_view_secret_key);
  bool r = invoke_http<light_rpc::GET_ADDRESS_TXS>(ireq, ires);
  THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_address_txs");
  //OpenMonero sends status=success, Mymonero doesn't.
  THROW_WALLET_EXCEPTION_IF((!ires.status.empty() && ires.status != "success"), error::no_connection_to_daemon, "get_address_txs");


  // Abort if no transactions
  if(ires.transactions.empty())
    return;

  // Create searchable vectors
  std::vector<crypto::hash> payments_txs;
  for(const auto &p: m_payments)
    payments_txs.push_back(p.second.m_tx_hash);
  std::vector<crypto::hash> unconfirmed_payments_txs;
  for(const auto &up: m_unconfirmed_payments)
    unconfirmed_payments_txs.push_back(up.second.m_pd.m_tx_hash);

  // for balance calculation
  uint64_t wallet_total_sent = 0;
  // txs in pool
  std::vector<crypto::hash> pool_txs;

  for (const auto &t: ires.transactions) {
    const uint64_t total_received = t.total_received;
    uint64_t total_sent = t.total_sent;

    // Check key images - subtract fake outputs from total_sent
    for(const auto &so: t.spent_outputs)
    {
      crypto::public_key tx_public_key;
      crypto::key_image key_image;
      THROW_WALLET_EXCEPTION_IF(so.tx_pub_key.size() != 64 || !oxenc::is_hex(so.tx_pub_key), error::wallet_internal_error, "Invalid tx_pub_key field");
      THROW_WALLET_EXCEPTION_IF(so.key_image.size() != 64 || !oxenc::is_hex(so.key_image), error::wallet_internal_error, "Invalid key_image field");
      tools::hex_to_type(so.tx_pub_key, tx_public_key);
      tools::hex_to_type(so.key_image, key_image);

      if(!light_wallet_key_image_is_ours(key_image, tx_public_key, so.out_index)) {
        THROW_WALLET_EXCEPTION_IF(so.amount > t.total_sent, error::wallet_internal_error, "Lightwallet: total sent is negative!");
        total_sent -= so.amount;
      }
    }

    // Do not add tx if empty.
    if(total_sent == 0 && total_received == 0)
      continue;

    crypto::hash payment_id = null_hash;
    crypto::hash tx_hash;

    THROW_WALLET_EXCEPTION_IF(t.payment_id.size() != 64 || !oxenc::is_hex(t.payment_id), error::wallet_internal_error, "Invalid payment_id field");
    THROW_WALLET_EXCEPTION_IF(t.hash.size() != 64 || !oxenc::is_hex(t.hash), error::wallet_internal_error, "Invalid hash field");
    tools::hex_to_type(t.payment_id, payment_id);
    tools::hex_to_type(t.hash, tx_hash);

    // lightwallet specific info
    bool incoming = (total_received > total_sent);
    address_tx address_tx;
    address_tx.m_tx_hash = tx_hash;
    address_tx.m_incoming = incoming;
    address_tx.m_amount  =  incoming ? total_received - total_sent : total_sent - total_received;
    address_tx.m_fee = 0;                 // TODO
    address_tx.m_unmined_flash = false;
    address_tx.m_was_flash = false;
    address_tx.m_block_height = t.height;
    address_tx.m_unlock_time  = t.unlock_time;
    address_tx.m_timestamp = t.timestamp;
    address_tx.m_type  = t.coinbase ? wallet::pay_type::miner : wallet::pay_type::in; // TODO(beldex): Only accounts for miner, but wait, do we even care about this code? Looks like openmonero code
    address_tx.m_mempool  = t.mempool;
    m_light_wallet_address_txs.emplace(tx_hash,address_tx);

    // populate data needed for history (m_payments, m_unconfirmed_payments, m_confirmed_txs)
    // INCOMING transfers
    if(total_received > total_sent) {
      payment_details payment;
      payment.m_tx_hash = tx_hash;
      payment.m_amount       = total_received - total_sent;
      payment.m_fee          = 0;         // TODO
      payment.m_unmined_flash = false;
      payment.m_was_flash = false;
      payment.m_block_height = t.height;
      payment.m_unlock_time  = t.unlock_time;
      payment.m_timestamp = t.timestamp;
      payment.m_type = t.coinbase ? wallet::pay_type::miner : wallet::pay_type::in; // TODO(beldex): Only accounts for miner, but wait, do we even care about this code? Looks like openmonero code

      if (t.mempool) {
        if (std::find(unconfirmed_payments_txs.begin(), unconfirmed_payments_txs.end(), tx_hash) == unconfirmed_payments_txs.end()) {
          pool_txs.push_back(tx_hash);
          // assume false as we don't get that info from the light wallet server
          crypto::hash payment_id;
          THROW_WALLET_EXCEPTION_IF(!tools::hex_to_type(t.payment_id, payment_id),
              error::wallet_internal_error, "Failed to parse payment id");
          emplace_or_replace(m_unconfirmed_payments, payment_id, pool_payment_details{payment, false});
          if (0 != m_callback) {
            m_callback->on_lw_unconfirmed_money_received(t.height, payment.m_tx_hash, payment.m_amount);
          }
        }
      } else {
        if (std::find(payments_txs.begin(), payments_txs.end(), tx_hash) == payments_txs.end()) {
          m_payments.emplace(tx_hash, payment);
          if (0 != m_callback) {
            m_callback->on_lw_money_received(t.height, payment.m_tx_hash, payment.m_amount);
          }
        }
      }
    // Outgoing transfers
    } else {
      uint64_t amount_sent = total_sent - total_received;
      cryptonote::transaction dummy_tx; // not used by light wallet
      // increase wallet total sent
      wallet_total_sent += total_sent;
      if (t.mempool)
      {
        // Handled by add_unconfirmed_tx in commit_tx
        // If sent from another wallet instance we need to add it
        if(m_unconfirmed_txs.find(tx_hash) == m_unconfirmed_txs.end())
        {
          unconfirmed_transfer_details utd;
          utd.m_amount_in = amount_sent;
          utd.m_amount_out = amount_sent;
          utd.m_change = 0;
          utd.m_payment_id = payment_id;
          utd.m_timestamp = t.timestamp;
          utd.m_state = wallet2::unconfirmed_transfer_details::pending;
          m_unconfirmed_txs.emplace(tx_hash,utd);
        }
      }
      else
      {
        // Only add if new
        auto confirmed_tx = m_confirmed_txs.find(tx_hash);
        if(confirmed_tx == m_confirmed_txs.end()) {
          // tx is added to m_unconfirmed_txs - move to confirmed
          if(m_unconfirmed_txs.find(tx_hash) != m_unconfirmed_txs.end())
          {
            process_unconfirmed(tx_hash, dummy_tx, t.height);
          }
          // Tx sent by another wallet instance
          else
          {
            confirmed_transfer_details ctd;
            ctd.m_amount_in = amount_sent;
            ctd.m_amount_out = amount_sent;
            ctd.m_change = 0;
            ctd.m_payment_id = payment_id;
            ctd.m_block_height = t.height;
            ctd.m_timestamp = t.timestamp;
            m_confirmed_txs.emplace(tx_hash,ctd);
          }
          if (0 != m_callback)
          {
            m_callback->on_lw_money_spent(t.height, tx_hash, amount_sent);
          }
        }
        // If not new - check the amount and update if necessary.
        // when sending a tx to same wallet the receiving amount has to be credited
        else
        {
          if(confirmed_tx->second.m_amount_in != amount_sent || confirmed_tx->second.m_amount_out != amount_sent)
          {
            MDEBUG("Adjusting amount sent/received for tx: <" + t.hash + ">. Is tx sent to own wallet? " << print_money(amount_sent) << " != " << print_money(confirmed_tx->second.m_amount_in));
            confirmed_tx->second.m_amount_in = amount_sent;
            confirmed_tx->second.m_amount_out = amount_sent;
            confirmed_tx->second.m_change = 0;
          }
        }
      }
    }
  }
  // TODO: purge old unconfirmed_txs
  remove_obsolete_pool_txs(pool_txs);

  // Calculate wallet balance
  m_light_wallet_balance = ires.total_received-wallet_total_sent;
  // MyMonero doesn't send unlocked balance
  if(ires.total_received_unlocked > 0)
    m_light_wallet_unlocked_balance = ires.total_received_unlocked-wallet_total_sent;
  else
    m_light_wallet_unlocked_balance = m_light_wallet_balance;
}

bool wallet2::light_wallet_parse_rct_str(const std::string& rct_string, const crypto::public_key& tx_pub_key, uint64_t internal_output_index, rct::key& decrypted_mask, rct::key& rct_commit, bool decrypt) const
{
  // rct string is empty if output is non RCT
  if (rct_string.empty())
    return false;
  // rct_string is a string with length 64+64+64 (<rct commit> + <encrypted mask> + <rct amount>)
  rct::key encrypted_mask;
  std::string rct_commit_str = rct_string.substr(0,64);
  std::string encrypted_mask_str = rct_string.substr(64,64);
  THROW_WALLET_EXCEPTION_IF(rct_commit_str.size() != 64 || !oxenc::is_hex(rct_commit_str), error::wallet_internal_error, "Invalid rct commit hash: " + rct_commit_str);
  THROW_WALLET_EXCEPTION_IF(encrypted_mask_str.size() != 64 || !oxenc::is_hex(encrypted_mask_str), error::wallet_internal_error, "Invalid rct mask: " + encrypted_mask_str);
  tools::hex_to_type(rct_commit_str, rct_commit);
  tools::hex_to_type(encrypted_mask_str, encrypted_mask);
  if (decrypt) {
    // Decrypt the mask
    crypto::key_derivation derivation;
    bool r = generate_key_derivation(tx_pub_key, get_account().get_keys().m_view_secret_key, derivation);
    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key derivation");
    crypto::secret_key scalar;
    crypto::derivation_to_scalar(derivation, internal_output_index, scalar);
    sc_sub(decrypted_mask.bytes,encrypted_mask.bytes,rct::hash_to_scalar(rct::sk2rct(scalar)).bytes);
  }
  return true;
}

bool wallet2::light_wallet_key_image_is_ours(const crypto::key_image& key_image, const crypto::public_key& tx_public_key, uint64_t out_index)
{
  // Lookup key image from cache
  std::map<uint64_t, crypto::key_image> index_keyimage_map;
  std::unordered_map<crypto::public_key, std::map<uint64_t, crypto::key_image> >::const_iterator found_pub_key = m_key_image_cache.find(tx_public_key);
  if(found_pub_key != m_key_image_cache.end()) {
    // pub key found. key image for index cached?
    index_keyimage_map = found_pub_key->second;
    std::map<uint64_t,crypto::key_image>::const_iterator index_found = index_keyimage_map.find(out_index);
    if(index_found != index_keyimage_map.end())
      return key_image == index_found->second;
  }

  // Not in cache - calculate key image
  crypto::key_image calculated_key_image;
  cryptonote::keypair in_ephemeral;

  // Subaddresses aren't supported in mymonero/openmonero yet. Roll out the original scheme:
  //   compute D = a*R
  //   compute P = Hs(D || i)*G + B
  //   compute x = Hs(D || i) + b      (and check if P==x*G)
  //   compute I = x*Hp(P)
  const account_keys& ack = get_account().get_keys();
  crypto::key_derivation derivation;
  bool r = crypto::generate_key_derivation(tx_public_key, ack.m_view_secret_key, derivation);
  CHECK_AND_ASSERT_MES(r, false, "failed to generate_key_derivation(" << tx_public_key << ", " << ack.m_view_secret_key << ")");

  r = crypto::derive_public_key(derivation, out_index, ack.m_account_address.m_spend_public_key, in_ephemeral.pub);
  CHECK_AND_ASSERT_MES(r, false, "failed to derive_public_key (" << derivation << ", " << out_index << ", " << ack.m_account_address.m_spend_public_key << ")");

  crypto::derive_secret_key(derivation, out_index, ack.m_spend_secret_key, in_ephemeral.sec);
  crypto::public_key out_pkey_test;
  r = crypto::secret_key_to_public_key(in_ephemeral.sec, out_pkey_test);
  CHECK_AND_ASSERT_MES(r, false, "failed to secret_key_to_public_key(" << in_ephemeral.sec << ")");
  CHECK_AND_ASSERT_MES(in_ephemeral.pub == out_pkey_test, false, "derived secret key doesn't match derived public key");

  crypto::generate_key_image(in_ephemeral.pub, in_ephemeral.sec, calculated_key_image);

  index_keyimage_map.emplace(out_index, calculated_key_image);
  m_key_image_cache.emplace(tx_public_key, index_keyimage_map);
  return key_image == calculated_key_image;
}

// Another implementation of transaction creation that is hopefully better
// While there is anything left to pay, it goes through random outputs and tries
// to fill the next destination/amount. If it fully fills it, it will use the
// remainder to try to fill the next one as well.
// The tx size if roughly estimated as a linear function of only inputs, and a
// new tx will be created when that size goes above a given fraction of the
// max tx size. At that point, more outputs may be added if the fee cannot be
// satisfied.
// If the next output in the next tx would go to the same destination (ie, we
// cut off at a tx boundary in the middle of paying a given destination), the
// fee will be carved out of the current input if possible, to avoid having to
// add another output just for the fee and getting change.
// This system allows for sending (almost) the entire balance, since it does
// not generate spurious change in all txes, thus decreasing the instantaneous
// usable balance.
// ── HF22: create_privacy_token_registration_tx ─────────────────────────────────────────────
// Build a register_privacy_token or mint_token transaction.
// Pads ZY destinations with self-sends to own subaddress[0] to reach
// MIN_TOKEN_MINT_OUTPUTS, satisfying the blockchain fan-out rule and
// immediately creating ring members for future spends of the new token.
std::vector<wallet2::pending_tx> wallet2::create_privacy_token_registration_tx(
    std::vector<cryptonote::tx_destination_entry> dsts,
    const crypto::token_id& token_id,
    const size_t fake_outs_count,
    uint32_t priority,
    const std::vector<uint8_t>& extra,
    uint32_t subaddr_account,
    std::set<uint32_t> subaddr_indices)
{
  const auto hf_ver = get_hard_fork_version();
  THROW_WALLET_EXCEPTION_IF(!hf_ver, error::wallet_internal_error,
      "Failed to get hard fork version from daemon");
  THROW_WALLET_EXCEPTION_IF(*hf_ver < feature::PRIVACY_TOKENS, error::wallet_internal_error,
      "Privacy token registration requires hard fork " +
          std::to_string(static_cast<unsigned>(feature::PRIVACY_TOKENS)) +
          " (current hard fork: " + std::to_string(static_cast<unsigned>(*hf_ver)) + ")");

  // Count how many ZY outputs are in the caller-supplied destinations.
  size_t zy_count = 0;
  for (const auto& d : dsts)
    if (d.is_zyphora()) ++zy_count;

  // Pad with zero-value self-sends until we reach the minimum.
  // Each dummy output goes to our own primary address so the wallet
  // receives and tracks them as legitimate ring-member candidates.
  if (zy_count < cryptonote::MIN_TOKEN_MINT_OUTPUTS)
  {
    const cryptonote::account_public_address self_addr =
        m_account.get_keys().m_account_address;
    const size_t needed = cryptonote::MIN_TOKEN_MINT_OUTPUTS - zy_count;

    for (size_t i = 0; i < needed; ++i)
    {
      cryptonote::tx_destination_entry dummy;
      dummy.addr         = self_addr;
      dummy.amount       = 0;       // dust output — just a ring member placeholder
      dummy.is_subaddress = false;
      dummy.token_id     = token_id;
      dsts.push_back(dummy);
    }

    MINFO("create_privacy_token_registration_tx: added " << needed
          << " self-send outputs to reach MIN_TOKEN_MINT_OUTPUTS ("
          << cryptonote::MIN_TOKEN_MINT_OUTPUTS << ")");
  }

  for(auto dest: dsts)
  {
    MINFO("create_privacy_token_registration_tx: amount " << dest.amount << ", is_subaddress " << dest.is_subaddress << ", token_id " << dest.token_id);
  }

  // The collateral unlock height is counted from the chain height. Take it from the
  // chain this wallet has synced, not from what the daemon claims: the daemon's target
  // height is whatever a peer (or the daemon itself) says the network is at, and a
  // wrong value would lock the collateral for far longer than the lock period. The
  // daemon's own height is only used to notice that the wallet is behind.
  std::string err;
  const uint64_t daemon_height = get_daemon_blockchain_height(err);
  THROW_WALLET_EXCEPTION_IF(!err.empty(), error::wallet_internal_error,
      std::string(ERR_MSG_NETWORK_HEIGHT_QUERY_FAILED) + err);
  const uint64_t blockchain_height = get_blockchain_current_height();
  THROW_WALLET_EXCEPTION_IF(daemon_height > blockchain_height + tokens::REGISTRATION_COLLATERAL_LOCK_TOLERANCE_BLOCKS,
      error::wallet_internal_error,
      "Wallet is not synced with the daemon (wallet height " + std::to_string(blockchain_height) +
          ", daemon height " + std::to_string(daemon_height) + "); refresh the wallet and try again");

  cryptonote::tx_destination_entry collateral_dest;
  collateral_dest.addr = get_subaddress({subaddr_account, 0});
  collateral_dest.amount = tokens::registration_collateral_amount(m_nettype);
  collateral_dest.is_subaddress = subaddr_account != 0;
  collateral_dest.token_id = crypto::null_tid;

  const uint64_t collateral_unlock_height = blockchain_height + tokens::REGISTRATION_COLLATERAL_LOCK_BLOCKS;
  collateral_dest.unlock_time = collateral_unlock_height;
  dsts.push_back(collateral_dest);

  MINFO("create_privacy_token_registration_tx: locking "
        << print_money(tokens::registration_collateral_amount(m_nettype))
        << " collateral until block " << collateral_unlock_height
        << " (" << tokens::REGISTRATION_COLLATERAL_LOCK_BLOCKS << " blocks)");

  const auto token_fee = tokens::fee_for_operation(
      *hf_ver, cryptonote::token_descriptor_operation_type::register_token, m_nettype);
  THROW_WALLET_EXCEPTION_IF(!token_fee.enabled, error::wallet_internal_error,
      "Privacy token operations are not enabled at the current hardfork");
  THROW_WALLET_EXCEPTION_IF(priority == tools::tx_priority_flash, error::wallet_internal_error,
      "Privacy token registration cannot use flash priority: the registration burn is fixed by consensus");
  MINFO("create_privacy_token_registration_tx: registration fee - burning "
        << print_money(token_fee.burn_amount) << " and paying "
        << print_money(token_fee.governance_amount)
        << " to the governance wallet");

  beldex_construct_tx_params tx_params = wallet2::construct_params(
      *hf_ver, txtype::register_privacy_token, priority,
      token_fee.burn_amount);
  tx_params.governance_fee_fixed = token_fee.governance_amount;

  // NOTE: the tx_extra collateral lock is written during tx construction
  // (construct_tx_with_tx_key), which is the first point where the collateral
  // output's blinding mask exists and the last point where tx.extra can still
  // change before the prefix hash is signed.
  auto ptx_vector = create_transactions_2(dsts, fake_outs_count, 0 /*unlock_time*/,
                                          priority, extra, subaddr_account,
                                          subaddr_indices, tx_params);

  // Check the lock that actually went into the transaction, against the same range
  // consensus accepts, so a wrong value is caught here and not by a rejected relay.
  for (const auto& ptx : ptx_vector)
  {
    uint64_t unlock_height = 0;
    THROW_WALLET_EXCEPTION_IF(!get_registration_collateral_unlock_height(ptx.tx, unlock_height),
        error::wallet_internal_error, "Token registration transaction has no collateral lock");
    THROW_WALLET_EXCEPTION_IF(!tokens::registration_collateral_unlock_height_valid(unlock_height, blockchain_height),
        error::wallet_internal_error,
        "Token registration collateral unlock height " + std::to_string(unlock_height) +
            " is outside the allowed range for height " + std::to_string(blockchain_height));
  }
  return ptx_vector;
}
// ─────────────────────────────────────────────────────────────────────────────
bool wallet2::get_registration_collateral_unlock_height(const cryptonote::transaction& tx, uint64_t& unlock_height)
{
  cryptonote::tx_extra_collateral_lock lock;
  if (!cryptonote::get_collateral_lock_from_tx_extra(tx.extra, lock) || lock.output_index >= tx.vout.size())
    return false;
  unlock_height = tx.get_unlock_time(lock.output_index);
  return true;
}

// ─────────────────────────────────────────────────────────────────────────────
std::vector<wallet2::pending_tx> wallet2::create_token_mint_tx(
    std::vector<cryptonote::tx_destination_entry> dsts,
    const crypto::token_id& token_id,
    const size_t fake_outs_count,
    uint32_t priority,
    const std::vector<uint8_t>& extra,
    uint32_t subaddr_account,
    std::set<uint32_t> subaddr_indices)
{
  auto hf_ver = get_hard_fork_version();
  THROW_WALLET_EXCEPTION_IF(!hf_ver, error::wallet_internal_error,
      "Failed to get hard fork version from daemon");
  const auto token_fee = tokens::fee_for_operation(
      *hf_ver, cryptonote::token_descriptor_operation_type::mint_token, m_nettype);
  THROW_WALLET_EXCEPTION_IF(!token_fee.enabled, error::wallet_internal_error,
      "Privacy token operations are not enabled at the current hardfork");
  beldex_construct_tx_params tx_params = wallet2::construct_params(
      *hf_ver, txtype::mint_token, priority, token_fee.burn_amount);
  tx_params.governance_fee_fixed = token_fee.governance_amount;

  return create_transactions_2(dsts, fake_outs_count, 0 /*unlock_time*/,
                               priority, extra, subaddr_account,
                               subaddr_indices, tx_params);
}
// ─────────────────────────────────────────────────────────────────────────────
std::vector<wallet2::pending_tx> wallet2::create_token_update_tx(
    const crypto::token_id& token_id,
    const size_t fake_outs_count,
    uint32_t priority,
    const std::vector<uint8_t>& extra,
    uint32_t subaddr_account,
    std::set<uint32_t> subaddr_indices)
{
  auto hf_ver = get_hard_fork_version();
  THROW_WALLET_EXCEPTION_IF(!hf_ver, error::wallet_internal_error,
      "Failed to get hard fork version from daemon");
  const auto token_fee = tokens::fee_for_operation(
      *hf_ver, cryptonote::token_descriptor_operation_type::update_token, m_nettype);
  THROW_WALLET_EXCEPTION_IF(!token_fee.enabled, error::wallet_internal_error,
      "Privacy token operations are not enabled at the current hardfork");
  beldex_construct_tx_params tx_params = wallet2::construct_params(
      *hf_ver, txtype::update_token, priority, token_fee.burn_amount);
  tx_params.governance_fee_fixed = token_fee.governance_amount;

  std::vector<cryptonote::tx_destination_entry> dsts; // Update tx typically doesn't transfer funds
  return create_transactions_2(dsts, fake_outs_count, 0 /*unlock_time*/,
                               priority, extra, subaddr_account,
                               subaddr_indices, tx_params);
}
// ─────────────────────────────────────────────────────────────────────────────
std::vector<wallet2::pending_tx> wallet2::create_token_burn_tx(
    const crypto::token_id& token_id,
    uint64_t amount,
    const size_t fake_outs_count,
    uint32_t priority,
    const std::vector<uint8_t>& extra,
    uint32_t subaddr_account,
    std::set<uint32_t> subaddr_indices)
{
  auto hf_ver = get_hard_fork_version();
  THROW_WALLET_EXCEPTION_IF(!hf_ver, error::wallet_internal_error,
      "Failed to get hard fork version from daemon");
  const auto token_fee = tokens::fee_for_operation(
      *hf_ver, cryptonote::token_descriptor_operation_type::burn_token, m_nettype);
  THROW_WALLET_EXCEPTION_IF(!token_fee.enabled, error::wallet_internal_error,
      "Privacy token operations are not enabled at the current hardfork");
  beldex_construct_tx_params tx_params = wallet2::construct_params(
      *hf_ver, txtype::burn_token, priority, token_fee.burn_amount);
  tx_params.governance_fee_fixed = token_fee.governance_amount;
  tx_params.burn_token_id = token_id;
  tx_params.burn_token_amount = amount;

  std::vector<cryptonote::tx_destination_entry> dsts; // Burn tx destroys supply without transfer outputs
  return create_transactions_2(dsts, fake_outs_count, 0 /*unlock_time*/,
                               priority, extra, subaddr_account,
                               subaddr_indices, tx_params);
}
// ─────────────────────────────────────────────────────────────────────────────
void wallet2::check_fee_subtractable_destinations(const std::vector<cryptonote::tx_destination_entry>& dsts,
    const unique_index_container& subtract_fee_from_outputs)
{
  for (const uint32_t index : subtract_fee_from_outputs)
  {
    THROW_WALLET_EXCEPTION_IF(index >= dsts.size(), error::subtract_fee_from_bad_index, index);
    // the fee is a BDX amount: taking it out of a token amount would shrink the token
    // payment by an unrelated number and leave the fee itself unfunded
    THROW_WALLET_EXCEPTION_IF(dsts[index].token_id != crypto::null_tid, error::subtract_fee_from_token_dest, index);
  }
}
//----------------------------------------------------------------------------------------------------
std::vector<wallet2::pending_tx> wallet2::create_transactions_2(std::vector<cryptonote::tx_destination_entry> dsts, const size_t fake_outs_count, const uint64_t unlock_time, uint32_t priority, const std::vector<uint8_t>& extra_base, uint32_t subaddr_account, std::set<uint32_t> subaddr_indices, beldex_construct_tx_params &tx_params, const unique_index_container& subtract_fee_from_outputs)
{
  tx_params.nettype = m_nettype;
  //ensure device is let in NONE mode in any case
  LOG_PRINT_L0("create_transactions_2 get_device prio:" << priority);
  hw::device &hwdev = m_account.get_device();
  std::unique_lock hwdev_lock{hwdev};
  hw::mode_resetter rst{hwdev};

  bool const is_bns_tx = (tx_params.tx_type == txtype::beldex_name_system);
    LOG_PRINT_L0("is_bns_tx:" << is_bns_tx);
  auto original_dsts = dsts;
  if (is_bns_tx)
  {
    THROW_WALLET_EXCEPTION_IF(dsts.size() != 0, error::wallet_internal_error, "beldex name system txs must not have any destinations set, has: " + std::to_string(dsts.size()));
    dsts.emplace_back(0, account_public_address{} /*address*/, false /*is_subaddress*/); // NOTE: Create a dummy dest that gets repurposed into the change output.
  }

  // check the type is burn or not
  bool const is_burn_tx = (tx_params.tx_type == txtype::coin_burn || tx_params.tx_type == txtype::burn_token);
    LOG_PRINT_L0("is_burn_tx:" << is_burn_tx);  
  if (is_burn_tx)
  {
    THROW_WALLET_EXCEPTION_IF(dsts.size() != 0, error::wallet_internal_error, "Burn txs must not have any destinations set, has: " + std::to_string(dsts.size()));
    THROW_WALLET_EXCEPTION_IF(priority == 5, error::wallet_internal_error, "Can not request a flash TX for coin_burn or burn_token transactions");
    dsts.emplace_back(0, account_public_address{} /*address*/, false /*is_subaddress*/); // NOTE: Create a dummy dest that gets repurposed into the change output.
  }

  // check the type is token register or not
  bool const is_token_register_tx = (tx_params.tx_type == txtype::register_privacy_token);
    LOG_PRINT_L0("is_token_register_tx:" << is_token_register_tx);
  if (is_token_register_tx)
  {
    const size_t zy_outputs = std::count_if(dsts.begin(), dsts.end(), [](const auto& d) { return d.is_zyphora(); });
    THROW_WALLET_EXCEPTION_IF(zy_outputs != cryptonote::MIN_TOKEN_MINT_OUTPUTS, error::wallet_internal_error,
        "Token register txs must have exactly " + std::to_string(cryptonote::MIN_TOKEN_MINT_OUTPUTS) +
        " zyphora destinations set, has: " + std::to_string(zy_outputs));
  }

  bool const is_token_mint_tx = (tx_params.tx_type == txtype::mint_token);
  LOG_PRINT_L0("is_token_mint_tx:" << is_token_mint_tx);
  if (is_token_mint_tx)  {
    THROW_WALLET_EXCEPTION_IF(dsts.size() == 0, error::wallet_internal_error, "Token mint txs must have at least 1 destinations set, has: " + std::to_string(dsts.size()));
  }

  bool const is_token_update_tx = (tx_params.tx_type == txtype::update_token);
  LOG_PRINT_L0("is_token_update_tx:" << is_token_update_tx);
  if (is_token_update_tx)  {
    THROW_WALLET_EXCEPTION_IF(dsts.size() != 0, error::wallet_internal_error, "Token update txs must not have any destinations set, has: " + std::to_string(dsts.size()));
    dsts.emplace_back(0, account_public_address{} /*address*/, false /*is_subaddress*/); // NOTE: Create a dummy dest that gets repurposed into the change output.
  }

  if(m_light_wallet) {
    // Populate m_transfers
    light_wallet_get_unspent_outs();
  }
  std::vector<std::pair<uint32_t, std::vector<size_t>>> unused_transfers_indices_per_subaddr;
  std::vector<std::pair<uint32_t, std::vector<size_t>>> unused_dust_indices_per_subaddr;
  uint64_t needed_money, total_needed_money;
  uint64_t accumulated_fee, accumulated_outputs, accumulated_change;
  
  std::vector<token_bucket> unused_tokens_indices_per_subaddr;
  std::unordered_map<crypto::token_id, uint64_t> token_needed_money; // 'needed_money' is the sum of the destination amounts, while 'total_needed_money' includes 'needed_money' plus the fee if not 'subtract_fee_from_outputs'
  std::unordered_map<crypto::token_id, uint64_t> accumulated_outputs_by_token;
  std::unordered_map<crypto::token_id, uint64_t> accumulated_change_by_token;

  struct TX {
    std::vector<size_t> selected_transfers;
    std::vector<cryptonote::tx_destination_entry> dsts;
    std::vector<bool> dsts_are_fee_subtractable;
    cryptonote::transaction tx;
    pending_tx ptx;
    size_t weight;
    uint64_t needed_fee;
    std::vector<std::vector<tools::wallet2::get_outs_entry>> outs;

    TX() : weight(0), needed_fee(0) {}

    void add(const cryptonote::tx_destination_entry &de, uint64_t amount, unsigned int original_output_index, bool merge_destinations, bool subtracting_fee) {
      if (merge_destinations)
      {
        std::vector<cryptonote::tx_destination_entry>::iterator i;
        i = std::find_if(dsts.begin(), dsts.end(), [&](const cryptonote::tx_destination_entry &d) {
          return d.token_id == de.token_id && !memcmp(&d.addr, &de.addr, sizeof(de.addr));
        });
        if (i == dsts.end())
        {
          dsts.push_back(de);
          dsts_are_fee_subtractable.push_back(subtracting_fee);
          i = dsts.end() - 1;
          i->amount = 0;
        }
        i->amount += amount;
      }
      else
      {
        THROW_WALLET_EXCEPTION_IF(original_output_index > dsts.size(), error::wallet_internal_error,
            std::string("original_output_index too large: ") + std::to_string(original_output_index) + " > " + std::to_string(dsts.size()));
        if (original_output_index == dsts.size())
        {
          dsts.push_back(de);
          dsts.back().amount = 0;
          dsts_are_fee_subtractable.push_back(subtracting_fee);
        }
        THROW_WALLET_EXCEPTION_IF(memcmp(&dsts[original_output_index].addr, &de.addr, sizeof(de.addr)), error::wallet_internal_error, "Mismatched destination address");
        dsts[original_output_index].amount += amount;
      }
    }

    // Returns destinations adjusted for given fee if subtract_fee_from_outputs is enabled
    std::vector<cryptonote::tx_destination_entry> get_adjusted_dsts(uint64_t needed_fee) const
    {
      uint64_t dest_total = 0;
      uint64_t subtractable_dest_total = 0;
      std::vector<size_t> subtractable_indices;
      subtractable_indices.reserve(dsts.size());
      for (size_t i = 0; i < dsts.size(); ++i)
      {
        dest_total += dsts[i].amount;
        if (dsts_are_fee_subtractable[i])
        {
          subtractable_dest_total += dsts[i].amount;
          subtractable_indices.push_back(i);
        }
      }

      if (subtractable_indices.empty()) // if subtract_fee_from_outputs is not enabled for this tx
        return dsts;

      THROW_WALLET_EXCEPTION_IF(subtractable_dest_total < needed_fee, error::tx_not_possible,
        subtractable_dest_total, dest_total, needed_fee);

      std::vector<cryptonote::tx_destination_entry> res = dsts;

      // subtract fees from destinations equally, rounded down, until dust is left where we subtract 1
      uint64_t subtractable_remaining = needed_fee;
      auto si_it = subtractable_indices.cbegin();
      uint64_t amount_to_subtract = 0;
      while (subtractable_remaining)
      {
        // Set the amount to subtract iterating at the beginning of the list so equal amounts are
        // subtracted throughout the list of destinations. We use max(x, 1) so that we we still step
        // forwards even when the amount remaining is less than the number of subtractable indices
        if (si_it == subtractable_indices.cbegin())
          amount_to_subtract = std::max<uint64_t>(subtractable_remaining / subtractable_indices.size(), 1);

        cryptonote::tx_destination_entry& d = res[*si_it];
        THROW_WALLET_EXCEPTION_IF(d.amount <= amount_to_subtract, error::zero_amount);

        subtractable_remaining -= amount_to_subtract;
        d.amount -= amount_to_subtract;
        ++si_it;

        // Wrap around to first subtractable index once we hit the end of the list
        if (si_it == subtractable_indices.cend())
          si_it = subtractable_indices.cbegin();
      }

      return res;
    }
  };
  std::vector<TX> txes;

  bool adding_fee; // true if new outputs go towards fee, rather than destinations
  uint64_t needed_fee, available_for_fee = 0;
  uint64_t upper_transaction_weight_limit = get_upper_transaction_weight_limit();
  const bool clsag = use_fork_rules(feature::CLSAG, 0);
  const bool bulletproof_plus = (tx_params.hf_version >= hf::hf20_bulletproof_plus) ? use_fork_rules(cryptonote::feature::BULLETPROOF_PLUS, 0) : false;
  const rct::RCTConfig rct_config{rct::RangeProofType::PaddedBulletproof, bulletproof_plus ? 4 : 3};
  const auto base_fee = get_base_fees();
  const uint64_t fee_percent = get_fee_percent(priority, tx_params.tx_type);
  uint64_t fixed_fee = 0;
  const uint64_t fee_quantization_mask = get_fee_quantization_mask();

  uint64_t burn_fixed = 0, burn_percent = 0;
  // Swap these out because we don't want them present for building intermediate temporary tx
  // calculations (which we don't actually use); we'll set them again at the end before we build the
  // real transactions.
  std::swap(burn_fixed, tx_params.burn_fixed);
  std::swap(burn_percent, tx_params.burn_percent);
  bool burning = burn_fixed || burn_percent;
  THROW_WALLET_EXCEPTION_IF(burning && tx_params.hf_version < feature::FEE_BURNING, error::wallet_internal_error, "cannot construct transaction: cannot burn amounts under the current hard fork");
  std::vector<uint8_t> extra_plus; // Copy and modified from input if modification needed
  const std::vector<uint8_t> &extra = burning ? extra_plus : extra_base;
  if (burning)
  {
    extra_plus = extra_base;
    add_burned_amount_to_tx_extra(extra_plus, 0);
    fixed_fee += burn_fixed;
    THROW_WALLET_EXCEPTION_IF(burn_percent > fee_percent, error::wallet_internal_error, "invalid burn fees: cannot burn more than the tx fee");
  }
  fixed_fee += tx_params.governance_fee_fixed;

  // throw if attempting a transaction with no destinations
  THROW_WALLET_EXCEPTION_IF(dsts.empty(), error::zero_destination);

  // throw if subtract_fee_from_outputs has a bad index or names a token destination
  check_fee_subtractable_destinations(dsts, subtract_fee_from_outputs);

  // throw if subtract_fee_from_outputs is enabled and we have too many outputs to fit into one tx
  THROW_WALLET_EXCEPTION_IF(subtract_fee_from_outputs.size() && dsts.size() > cryptonote::TX_BULLETPROOF_MAX_OUTPUTS - 1,
    error::wallet_internal_error, "subtractfeefrom transfers cannot be split over multiple transactions yet");

  // calculate total amount being sent to all destinations
  // throw if total amount overflows uint64_t
  needed_money = 0;

  if(is_token_register_tx)
  {
    for(auto& dt: dsts)
    {
      if (dt.token_id == crypto::null_tid)
      {
        needed_money += dt.amount;
        LOG_PRINT_L2("transfer: adding native " << print_money(dt.amount) << ", for a total of " << print_money(needed_money));
        THROW_WALLET_EXCEPTION_IF(needed_money < dt.amount, error::tx_sum_overflow, dsts, 0, m_nettype);
      }
    }
  }
  else if(is_token_mint_tx)
  {
    LOG_PRINT_L2("mint_token tx: minted token outputs do not require wallet token inputs");
  }
  else {
    for(auto& dt: dsts)
    {
      THROW_WALLET_EXCEPTION_IF(0 == dt.amount && !(is_bns_tx || is_burn_tx || is_token_update_tx), error::zero_destination);

      if(dt.token_id != crypto::null_tid)
      {
        token_needed_money[dt.token_id] += dt.amount;
        LOG_PRINT_L2("transfer: adding " << print_money(dt.amount) << " of token " << dt.token_id << ", for a total of " << print_money (token_needed_money[dt.token_id]));
        THROW_WALLET_EXCEPTION_IF(token_needed_money[dt.token_id] < dt.amount, error::tx_sum_overflow, dsts, 0, m_nettype);
      } else {
        needed_money += dt.amount;
        LOG_PRINT_L2("transfer: adding " << print_money(dt.amount) << ", for a total of " << print_money (needed_money));
        THROW_WALLET_EXCEPTION_IF(needed_money < dt.amount, error::tx_sum_overflow, dsts, 0, m_nettype);
      }
    }
  }

  if (tx_params.tx_type == txtype::burn_token)
  {
    token_needed_money[tx_params.burn_token_id] += tx_params.burn_token_amount;
    LOG_PRINT_L2("transfer: reserving " << print_money(tx_params.burn_token_amount) << " of token "
        << tx_params.burn_token_id << " for burn, for a total of "
        << print_money(token_needed_money[tx_params.burn_token_id]));
    THROW_WALLET_EXCEPTION_IF(token_needed_money[tx_params.burn_token_id] < tx_params.burn_token_amount,
        error::tx_sum_overflow, dsts, 0, m_nettype);
  }

  LOG_PRINT_L2("Total needed money: " << print_money(needed_money));
  for(auto it : token_needed_money)
  {
    LOG_PRINT_L2("Total needed money for token " << it.first << ": " << it.second);
  }
  // need money should be zero for the is_token_register_tx
  // throw if attempting a transaction with no money
  THROW_WALLET_EXCEPTION_IF((needed_money == 0 && token_needed_money.empty()) && !(is_bns_tx || is_burn_tx|| is_token_register_tx || is_token_mint_tx || is_token_update_tx), error::zero_destination);

  std::map<uint32_t, std::pair<uint64_t, std::pair<uint64_t, uint64_t>>> unlocked_balance_per_subaddr = unlocked_balance_per_subaddress(subaddr_account, false);
  std::map<uint32_t, uint64_t> balance_per_subaddr = balance_per_subaddress(subaddr_account, false);

  std::map<uint32_t, std::unordered_map<crypto::token_id, uint64_t>> unlocked_token_balances_by_subaddr = unlocked_token_balances_per_subaddress(subaddr_account, true);
  std::map<uint32_t, std::unordered_map<crypto::token_id, uint64_t>> token_balances_by_subaddr = token_balances_per_subaddress(subaddr_account, false);

  if (subaddr_indices.empty()) // "index=<N1>[,<N2>,...]" wasn't specified -> use all the indices with non-zero unlocked balance
  {
    for (const auto& i : balance_per_subaddr)
      subaddr_indices.insert(i.first);
    for (const auto& i : token_balances_by_subaddr)
      subaddr_indices.insert(i.first);
  }

  // early out if we know we can't make it anyway
  // we could also check for being within FEE_PER_KB, but if the fee calculation
  // ever changes, this might be missed, so let this go through
  const uint64_t min_outputs = (tx_params.tx_type == cryptonote::txtype::beldex_name_system || tx_params.tx_type == cryptonote::txtype::coin_burn || tx_params.tx_type == cryptonote::txtype::update_token) ? 1 : 2; // BNS/coin_burn/update can stay single-output; burn_token must satisfy the HF17 2-output minimum
  {
    uint64_t min_fee = (
        base_fee.first * estimate_rct_tx_size(1, fake_outs_count, min_outputs, extra.size(), clsag, bulletproof_plus) +
        base_fee.second * min_outputs
    ) * fee_percent / 100;

    total_needed_money = needed_money + (subtract_fee_from_outputs.size() ? 0 : min_fee) + fixed_fee;
    uint64_t balance_subtotal = 0;
    uint64_t unlocked_balance_subtotal = 0;
    std::unordered_map<crypto::token_id, uint64_t> token_balance_subtotal;
    std::unordered_map<crypto::token_id, uint64_t> unlocked_token_balance_subtotal;
    for (uint32_t index_minor : subaddr_indices)
    {
      balance_subtotal += balance_per_subaddr[index_minor];
      unlocked_balance_subtotal += unlocked_balance_per_subaddr[index_minor].first;
      const auto total_token_it = token_balances_by_subaddr.find(index_minor);
      if (total_token_it != token_balances_by_subaddr.end())
      {
        for (const auto& [token_id, amount] : total_token_it->second)
          token_balance_subtotal[token_id] += amount;
      }
      const auto token_it = unlocked_token_balances_by_subaddr.find(index_minor);
      if (token_it == unlocked_token_balances_by_subaddr.end())
        continue;
      for (const auto& [token_id, amount] : token_it->second)
        unlocked_token_balance_subtotal[token_id] += amount;
    }
    THROW_WALLET_EXCEPTION_IF(total_needed_money > balance_subtotal || min_fee + fixed_fee > balance_subtotal, error::not_enough_money,
      balance_subtotal, needed_money, 0);
    // first check overall balance is enough, then unlocked one, so we throw distinct exceptions
    THROW_WALLET_EXCEPTION_IF(total_needed_money > unlocked_balance_subtotal || min_fee + fixed_fee > unlocked_balance_subtotal, error::not_enough_unlocked_money,
        unlocked_balance_subtotal, needed_money, 0);
    
    // For register_privacy_token we mint the token in this transaction, so only the native
    // balance used to pay fees needs to exist in the wallet.
    if (!is_token_register_tx && !is_token_mint_tx)
    {
      for (const auto& [token_id, required_amount] : token_needed_money)
      {
        const auto total_found = token_balance_subtotal.find(token_id);
        const uint64_t total_token_amount = total_found == token_balance_subtotal.end() ? 0 : total_found->second;
        const auto found = unlocked_token_balance_subtotal.find(token_id);
        const uint64_t unlocked_token_amount = found == unlocked_token_balance_subtotal.end() ? 0 : found->second;
        LOG_PRINT_L2("Total balance for token " << token_id << ": " << print_money(total_token_amount)
            << ", needed: " << print_money(required_amount));
        THROW_WALLET_EXCEPTION_IF(required_amount > total_token_amount, error::not_enough_money,
            total_token_amount, required_amount, 0);
        LOG_PRINT_L2("Unlocked balance for token " << token_id << ": " << print_money(unlocked_token_amount)
            << ", needed: " << print_money(required_amount));
        THROW_WALLET_EXCEPTION_IF(required_amount > unlocked_token_amount, error::not_enough_unlocked_money,
            unlocked_token_amount, required_amount, 0);
      }
    }
  }

  for (uint32_t i : subaddr_indices) // subaddr_indices contails all the subaddress can able to spend native+token
    LOG_PRINT_L2("Candidate subaddress index for spending: " << i);

  // determine threshold for fractional amount
  const size_t tx_weight_one_ring = estimate_tx_weight(1, fake_outs_count, 2, 0, clsag, bulletproof_plus);
  const size_t tx_weight_two_rings = estimate_tx_weight(2, fake_outs_count, 2, 0, clsag, bulletproof_plus);
  THROW_WALLET_EXCEPTION_IF(tx_weight_one_ring > tx_weight_two_rings, error::wallet_internal_error, "Estimated tx weight with 1 input is larger than with 2 inputs!");
  const size_t tx_weight_per_ring = tx_weight_two_rings - tx_weight_one_ring;
  const uint64_t fractional_threshold = base_fee.first * fee_percent / 100 * tx_weight_per_ring;

  // gather all dust and non-dust outputs belonging to specified subaddresses
  size_t num_nondust_outputs = 0;
  size_t num_token_outputs = 0;
  size_t num_dust_outputs = 0;
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details& td = m_transfers[i];
    if (!is_spent(td, false) && !td.m_frozen && !td.m_key_image_partial && is_transfer_unlocked(td) && td.m_subaddr_index.major == subaddr_account && subaddr_indices.count(td.m_subaddr_index.minor) == 1)
    {
      if (td.amount() > m_ignore_outputs_above || td.amount() < m_ignore_outputs_below)
      {
        MDEBUG("Ignoring output " << i << " of amount " << print_money(td.amount()) << " which is outside prescribed range [" << print_money(m_ignore_outputs_below) << ", " << print_money(m_ignore_outputs_above) << "]");
        continue;
      }
      const uint32_t index_minor = td.m_subaddr_index.minor;
      auto find_predicate = [&index_minor](const std::pair<uint32_t, std::vector<size_t>>& x) { return x.first == index_minor; };
      if (td.m_token_id != crypto::null_tid && td.is_rct())
      {
        auto found = std::find_if(
            unused_tokens_indices_per_subaddr.begin(),
            unused_tokens_indices_per_subaddr.end(),
            [&](const token_bucket& x) {
              return x.token_id == td.m_token_id && x.subaddr_minor == index_minor;
            });
        if (found == unused_tokens_indices_per_subaddr.end())
        {
          unused_tokens_indices_per_subaddr.push_back({td.m_token_id, index_minor, {i}});
        }
        else
        {
          found->outputs.push_back(i);
        }
        ++num_token_outputs;
      }
      else if (td.is_rct())
      {
        auto found = std::find_if(unused_transfers_indices_per_subaddr.begin(), unused_transfers_indices_per_subaddr.end(), find_predicate);
        if (found == unused_transfers_indices_per_subaddr.end())
        {
          unused_transfers_indices_per_subaddr.push_back({index_minor, {i}});
        }
        else
        {
          found->second.push_back(i);
        }
        ++num_nondust_outputs;
      }
      else
      {
        auto found = std::find_if(unused_dust_indices_per_subaddr.begin(), unused_dust_indices_per_subaddr.end(), find_predicate);
        if (found == unused_dust_indices_per_subaddr.end())
        {
          unused_dust_indices_per_subaddr.push_back({index_minor, {i}});
        }
        else
        {
          found->second.push_back(i);
        }
        ++num_dust_outputs;
      }
    }
  }

  LOG_PRINT_L2("Found " << num_nondust_outputs << " non-dust outputs and " << num_dust_outputs << " dust outputs and " << num_token_outputs << " token outputs in the wallet for the specified subaddresses");

  // upto above token needed money is calculated and all unused token outputs are gathered.
  // sort output indices
  {
    auto sort_predicate = [&unlocked_balance_per_subaddr] (const std::pair<uint32_t, std::vector<size_t>>& x, const std::pair<uint32_t, std::vector<size_t>>& y)
    {
      return unlocked_balance_per_subaddr[x.first].first > unlocked_balance_per_subaddr[y.first].first;
    };
    std::sort(unused_transfers_indices_per_subaddr.begin(), unused_transfers_indices_per_subaddr.end(), sort_predicate);
    std::sort(unused_dust_indices_per_subaddr.begin(), unused_dust_indices_per_subaddr.end(), sort_predicate);
  }

  {
    auto sort_predicate = [&unlocked_balance_per_subaddr] (const token_bucket& x, const token_bucket& y)
    {
      return unlocked_balance_per_subaddr[x.subaddr_minor].first > unlocked_balance_per_subaddr[y.subaddr_minor].first;
    };
    std::sort(unused_tokens_indices_per_subaddr.begin(), unused_tokens_indices_per_subaddr.end(), sort_predicate);
  }

  LOG_PRINT_L2("Starting with " << num_nondust_outputs << " non-dust outputs and " << num_dust_outputs << " dust outputs and " << num_token_outputs << " token outputs");

  if (unused_dust_indices_per_subaddr.empty() && unused_transfers_indices_per_subaddr.empty() && unused_tokens_indices_per_subaddr.empty())
    return std::vector<wallet2::pending_tx>();

  // if empty, put dummy entry so that the front can be referenced later in the loop
  if (unused_dust_indices_per_subaddr.empty())
    unused_dust_indices_per_subaddr.push_back({});
  if (unused_transfers_indices_per_subaddr.empty())
    unused_transfers_indices_per_subaddr.push_back({});
  if (unused_tokens_indices_per_subaddr.empty())
    unused_tokens_indices_per_subaddr.push_back({crypto::null_tid, 0, {}});

  // start with an empty tx
  txes.push_back(TX());
  accumulated_fee = 0;
  accumulated_outputs = 0;
  accumulated_change = 0;
  adding_fee = false;
  needed_fee = 0;
  std::vector<std::vector<tools::wallet2::get_outs_entry>> outs;

  if (is_token_register_tx || is_token_mint_tx)
  {
    txes.back().dsts = dsts;
    txes.back().dsts_are_fee_subtractable.assign(dsts.size(), false);
    dsts.clear();
    adding_fee = true;
  }
  else if (is_burn_tx || is_token_update_tx)
  {
    txes.back().dsts = dsts;
    txes.back().dsts_are_fee_subtractable.assign(dsts.size(), false);
    dsts.clear();
    adding_fee = tx_params.tx_type != txtype::burn_token;
  }

  // for rct, since we don't see the amounts, we will try to make all transactions
  // look the same, with 1 or 2 inputs, and 2 outputs. One input is preferable, as
  // this prevents linking to another by provenance analysis, but two is ok if we
  // try to pick outputs not from the same block. We will get two outputs, one for
  // the destination, and one for change.
  LOG_PRINT_L2("checking preferred");
  std::vector<size_t> preferred_inputs;
  std::unordered_map<crypto::token_id, std::vector<size_t>> preferred_token_inputs;
  uint64_t rct_outs_needed = 2 * (fake_outs_count + 1);
  rct_outs_needed += 100; // some fudge factor since we don't know how many are locked
  {
    // this is used to build a tx that's 1 or 2 inputs, and 1 or 2 outputs, which will get us a known fee.
    uint64_t estimated_fee = estimate_fee(2, fake_outs_count, min_outputs, extra.size(), clsag, bulletproof_plus, base_fee, fee_percent, fixed_fee, fee_quantization_mask);
    LOG_PRINT_L1("Estimated_fee for rct tx: " << estimated_fee);
    LOG_PRINT_L1("needed_money for rct tx: " << needed_money);
    total_needed_money = needed_money + (subtract_fee_from_outputs.size() ? 0 : estimated_fee);
    preferred_inputs = pick_preferred_rct_inputs(total_needed_money, subaddr_account, subaddr_indices);
    if (!is_token_register_tx && !is_token_mint_tx)
      preferred_token_inputs = pick_preferred_rct_inputs_for_token(token_needed_money, subaddr_account, subaddr_indices);
    if (!preferred_inputs.empty())
    {
      std::string s;
      for (auto i: preferred_inputs) s += boost::lexical_cast<std::string>(i) + " (" + print_money(m_transfers[i].amount()) + ") ";
      LOG_PRINT_L1("Found preferred rct inputs for rct tx: " << s << " " << unused_transfers_indices_per_subaddr.size() << " subaddress minor indices with unlocked balance");

      // bring the list of available outputs stored by the same subaddress index to the front of the list
      uint32_t index_minor = m_transfers[preferred_inputs[0]].m_subaddr_index.minor;
      for (size_t i = 1; i < unused_transfers_indices_per_subaddr.size(); ++i)
      {
        if (unused_transfers_indices_per_subaddr[i].first == index_minor)
        {
          std::swap(unused_transfers_indices_per_subaddr[0], unused_transfers_indices_per_subaddr[i]);
          break;
        }
      }
      for (size_t i = 1; i < unused_dust_indices_per_subaddr.size(); ++i)
      {
        if (unused_dust_indices_per_subaddr[i].first == index_minor)
        {
          std::swap(unused_dust_indices_per_subaddr[0], unused_dust_indices_per_subaddr[i]);
          break;
        }
      }
    }

    if (!preferred_token_inputs.empty())
    {
      for (const auto& [token_id, indices] : preferred_token_inputs)
      {
        std::string s;
        for (auto i: indices) s += boost::lexical_cast<std::string>(i) + " (" + print_money(m_transfers[i].amount()) + ") ";
        LOG_PRINT_L1("Found preferred rct inputs for token " << token_id << " for rct tx: " << s << " " << unused_tokens_indices_per_subaddr.size() << " token-subaddress pairs with unlocked balance");
      }

      // bring the list of available outputs stored by the same subaddress index to the front of the list
      auto it = preferred_token_inputs.begin();
      if (!it->second.empty())
      {
        const uint32_t index_minor = m_transfers[it->second.front()].m_subaddr_index.minor;
        for (size_t i = 1; i < unused_tokens_indices_per_subaddr.size(); ++i)
        {
          if (unused_tokens_indices_per_subaddr[i].subaddr_minor == index_minor)
          {
            std::swap(unused_tokens_indices_per_subaddr[0], unused_tokens_indices_per_subaddr[i]);
            break;
          }
        }
      }
    }
  }
  LOG_PRINT_L2("done checking preferred");

  // Group destinations by asset so all outputs of the same token id are
  // contiguous, with native (null_tid) first. The selection loop only applies a
  // picked output's leftover value to consecutive destinations of the *same*
  // asset; if a native output's run is interrupted by a token destination, its
  // remaining value is discarded and the native funds can be exhausted even
  // with ample balance. Grouping keeps each asset's destinations together so a
  // single large input pays them all before the asset boundary; the unspent
  // input value is reclaimed as native change at construction. null_tid is all
  // zero bytes, so a memcmp ordering places native first and groups tokens.
  // Skipped when subtract_fee_from_outputs is set, since it indexes destinations.
  if (subtract_fee_from_outputs.empty())
  {
    std::stable_sort(dsts.begin(), dsts.end(),
        [](const cryptonote::tx_destination_entry& a, const cryptonote::tx_destination_entry& b) {
          return memcmp(a.token_id.data, b.token_id.data, sizeof(a.token_id.data)) < 0;
        });
  }

  // while:
  // - we have something to send
  // - or we need to gather more fee
  // - or we have just one input in that tx, which is rct (to try and make all/most rct txes 2/2)
  unsigned int original_output_index = 0, destination_index = 0;
  LOG_PRINT_L2("Start of main loop, dsts.size() " << dsts.size() << ", needed_money " << print_money(needed_money) << ", adding_fee " << unused_transfers_indices_per_subaddr.size() << " " << unused_dust_indices_per_subaddr.size());
  std::vector<size_t>* unused_transfers_indices = &unused_transfers_indices_per_subaddr[0].second;
  std::vector<size_t>* unused_dust_indices      = &unused_dust_indices_per_subaddr[0].second;
  
  auto get_current_token_id = [&]() -> crypto::token_id
  {
    if (adding_fee)
      return crypto::null_tid;
    if (tx_params.tx_type == txtype::burn_token && accumulated_outputs_by_token[tx_params.burn_token_id] < tx_params.burn_token_amount)
      return tx_params.burn_token_id;
    if (dsts.empty())
      return crypto::null_tid;
    return dsts[0].token_id;
  };
  auto get_current_preferred_inputs = [&]() -> std::vector<size_t>*
  {
    const crypto::token_id current_token_id = get_current_token_id();
    if (current_token_id == crypto::null_tid)
      return &preferred_inputs;
    auto it = preferred_token_inputs.find(current_token_id);
    return it == preferred_token_inputs.end() ? nullptr : &it->second;
  };
  auto has_current_preferred_inputs = [&]() -> bool
  {
    std::vector<size_t>* current_preferred_inputs = get_current_preferred_inputs();
    return current_preferred_inputs && !current_preferred_inputs->empty();
  };

  hwdev.set_mode(hw::device::mode::TRANSACTION_CREATE_FAKE);
  while ((!dsts.empty() && dsts[0].amount > 0) || adding_fee || get_current_token_id() != crypto::null_tid || has_current_preferred_inputs() || should_pick_a_second_output(txes.back().selected_transfers.size(), *unused_transfers_indices, *unused_dust_indices)) {
    TX &tx = txes.back();

    LOG_PRINT_L2("Start of loop with " << unused_transfers_indices->size() << " " << unused_dust_indices->size() << ", tx.dsts.size() " << tx.dsts.size());
    LOG_PRINT_L2("unused_transfers_indices: " << strjoin(*unused_transfers_indices, " "));
    LOG_PRINT_L2("unused_dust_indices: " << strjoin(*unused_dust_indices, " "));
    LOG_PRINT_L2("dsts size " << dsts.size() << ", first " << (dsts.empty() ? "-" : cryptonote::print_money(dsts[0].amount)));
    LOG_PRINT_L2("adding_fee " << adding_fee);

    // if we need to spend money and don't have any left, we fail
    const bool native_pools_empty = unused_dust_indices->empty() && unused_transfers_indices->empty();
    const crypto::token_id current_token_id = get_current_token_id();
    const bool needs_token_input = current_token_id != crypto::null_tid;
    const std::vector<size_t>* current_token_bucket = needs_token_input
        ? find_token_bucket(unused_tokens_indices_per_subaddr, current_token_id, unused_transfers_indices_per_subaddr[0].first)
        : nullptr;
    if (native_pools_empty && (!needs_token_input || !current_token_bucket || current_token_bucket->empty())) {
      LOG_PRINT_L2("No more outputs to choose from");
      THROW_WALLET_EXCEPTION_IF(1, error::tx_not_possible, unlocked_balance(subaddr_account, false,NULL,NULL), needed_money, accumulated_fee + needed_fee);
    }

    // get a random unspent output and use it to pay part (or all) of the current destination (and maybe next one, etc)
    // This could be more clever, but maybe at the cost of making probabilistic inferences easier
    size_t idx;
    std::vector<size_t>* current_preferred_inputs = get_current_preferred_inputs();
    if (current_preferred_inputs && !current_preferred_inputs->empty()) {
      idx = pop_back(*current_preferred_inputs);
      pop_if_present(*unused_transfers_indices, idx);
      pop_if_present(*unused_dust_indices, idx);
      pop_if_present(unused_tokens_indices_per_subaddr, idx);
    } else if (current_token_id == crypto::null_tid &&
               (dsts.empty() || (dsts[0].amount == 0 && !(is_bns_tx || is_burn_tx || is_token_update_tx))) &&
               !adding_fee) {
      // NOTE: A BNS tx sets dsts[0].amount to 0, but this branch is for the
      // 2 inputs/2 outputs. We only have 1 output as BNS transactions are
      // distinguishable, so we actually want the last branch which uses unused
      // outputs in the wallet to pay off the BNS fee.

      // the "make rct txes 2/2" case - we pick a small value output to "clean up" the wallet too
      std::vector<size_t> indices = get_only_rct(*unused_dust_indices, *unused_transfers_indices);
      idx = pop_best_value(indices, tx.selected_transfers, true);

      // we might not want to add it if it's a large output and we don't have many left
      uint64_t min_output_value = m_min_output_value;
      uint32_t min_output_count = m_min_output_count;
      if (min_output_value == 0 && min_output_count == 0)
      {
        min_output_value = DEFAULT_MIN_OUTPUT_VALUE;
        min_output_count = DEFAULT_MIN_OUTPUT_COUNT;
      }
      if (m_transfers[idx].amount() >= min_output_value) {
        if (get_count_above(m_transfers, *unused_transfers_indices, min_output_value) < min_output_count) {
          LOG_PRINT_L2("Second output was not strictly needed, and we're running out of outputs above " << print_money(min_output_value) << ", not adding");
          break;
        }
      }

      // since we're trying to add a second output which is not strictly needed,
      // we only add it if it's unrelated enough to the first one
      float relatedness = get_output_relatedness(m_transfers[idx], m_transfers[tx.selected_transfers.front()]);
      if (relatedness > SECOND_OUTPUT_RELATEDNESS_THRESHOLD)
      {
        LOG_PRINT_L2("Second output was not strictly needed, and relatedness " << relatedness << ", not adding");
        break;
      }
      pop_if_present(*unused_transfers_indices, idx);
      pop_if_present(*unused_dust_indices, idx);
      pop_if_present(unused_tokens_indices_per_subaddr, idx);
    } else
    {
      if (current_token_id == crypto::null_tid)
      {
        idx = pop_best_value(unused_transfers_indices->empty() ? *unused_dust_indices : *unused_transfers_indices, tx.selected_transfers);
      }
      else
      {
        std::vector<size_t>* token_bucket = find_token_bucket(
            unused_tokens_indices_per_subaddr, current_token_id, unused_transfers_indices_per_subaddr[0].first);
        THROW_WALLET_EXCEPTION_IF(!token_bucket || token_bucket->empty(), error::tx_not_possible,
            unlocked_balance(subaddr_account, false, NULL, NULL), token_needed_money[current_token_id], accumulated_fee + needed_fee);
        idx = pop_best_value(*token_bucket, tx.selected_transfers);
      }
    }

    const transfer_details &td = m_transfers[idx];
    LOG_PRINT_L2("Picking output " << idx << ", amount " << print_money(td.amount()) << ", ki " << td.m_key_image);
    const crypto::token_id selected_token_id = td.get_token_id();

    // add this output to the list to spend
    tx.selected_transfers.push_back(idx);
    uint64_t available_amount = td.amount();
    accumulated_outputs += available_amount;
    
    {
      uint64_t& output_bucket = accumulated_outputs_by_token[td.get_token_id()];
      THROW_WALLET_EXCEPTION_IF(output_bucket > std::numeric_limits<uint64_t>::max() - available_amount,
        error::wallet_internal_error, "accumulated output overflow in per-token accumulator");
      output_bucket += available_amount;
    }

    // clear any fake outs we'd already gathered, since we'll need a new set
    outs.clear();

    // Token-aware weight estimate for the tx as selected so far: zyphora
    // inputs/outputs carry much larger signatures and proofs than native ones
    // (ZY_sig, BGE surjection, aggregation and balance proofs), so the token
    // counts must feed the estimate or the weight-based split below triggers
    // far too late and the finished tx blows the hard weight limit.
    const auto estimate_current_tx_weight = [&]() {
      const auto [token_ins, token_outs] = count_token_inputs_outputs(m_transfers, tx.selected_transfers, tx.dsts);
      const size_t pending_token_out = (!dsts.empty() && dsts[0].token_id != crypto::null_tid) ? 1 : 0;
      return estimate_tx_weight(tx.selected_transfers.size(), fake_outs_count, tx.dsts.size()+1, extra.size(), clsag, bulletproof_plus,
          token_ins, token_outs + pending_token_out);
    };

    if (adding_fee)
    {
      THROW_WALLET_EXCEPTION_IF(selected_token_id != crypto::null_tid, error::wallet_internal_error,
          "Selected non-native input while accumulating native transaction fee");
      LOG_PRINT_L2("We need more fee, adding it to fee");
      available_for_fee += available_amount;
    }
    else
    {
      while (!dsts.empty() && dsts[0].token_id == selected_token_id && dsts[0].amount <= available_amount &&
             estimate_current_tx_weight() <
                 tx_weight_target(upper_transaction_weight_limit))
      {
        // we can fully pay that destination
        LOG_PRINT_L2("We can fully pay " << get_account_address_as_str(m_nettype, dsts[0].is_subaddress, dsts[0].addr) <<
          " for " << print_money(dsts[0].amount));
        const bool subtract_fee_from_this_dest = subtract_fee_from_outputs.count(destination_index);
        tx.add(dsts[0], dsts[0].amount, original_output_index, m_merge_destinations, subtract_fee_from_this_dest);
        available_amount -= dsts[0].amount;
        dsts[0].amount = 0;
        pop_index(dsts, 0);
        ++original_output_index;
        ++destination_index;
      }

      if (available_amount > 0 && !dsts.empty() && dsts[0].token_id == selected_token_id &&
          estimate_current_tx_weight() <
              tx_weight_target(upper_transaction_weight_limit)) {
        // we can partially fill that destination
        LOG_PRINT_L2("We can partially pay " << get_account_address_as_str(m_nettype, dsts[0].is_subaddress, dsts[0].addr) <<
          " for " << print_money(available_amount) << "/" << print_money(dsts[0].amount));
        const bool subtract_fee_from_this_dest = subtract_fee_from_outputs.count(destination_index);
        tx.add(dsts[0], available_amount, original_output_index, m_merge_destinations,subtract_fee_from_this_dest);
        dsts[0].amount -= available_amount;
        available_amount = 0;
      }
    }

    // here, check if we need to sent tx and start a new one
    LOG_PRINT_L2("Considering whether to create a tx now, " << tx.selected_transfers.size() << " inputs, tx limit "
      << upper_transaction_weight_limit);
    bool try_tx = false;
    // if we have preferred picks, but haven't yet used all of them, continue
    if (!has_current_preferred_inputs())
    {
      if (adding_fee)
      {
        /* might not actually be enough if adding this output bumps size to next kB, but we need to try */
        try_tx = available_for_fee >= needed_fee;
      }
      else
      {
        const size_t estimated_rct_tx_weight = estimate_current_tx_weight();
        const bool token_burn_pending = tx_params.tx_type == txtype::burn_token &&
            accumulated_outputs_by_token[tx_params.burn_token_id] < tx_params.burn_token_amount;
        try_tx = !token_burn_pending && (dsts.empty() || (estimated_rct_tx_weight >= tx_weight_target(upper_transaction_weight_limit)));
        THROW_WALLET_EXCEPTION_IF(try_tx && tx.dsts.empty(), error::tx_too_big, estimated_rct_tx_weight, upper_transaction_weight_limit);
      }
    }

    if (try_tx) {
      cryptonote::transaction test_tx;
      pending_tx test_ptx;

      const size_t num_outputs = get_num_outputs(tx.dsts, m_transfers, tx.selected_transfers, tx_params);
      {
        const auto [token_ins, token_outs] = count_token_inputs_outputs(m_transfers, tx.selected_transfers, tx.dsts);
        needed_fee = estimate_fee(tx.selected_transfers.size(), fake_outs_count, num_outputs, extra.size(), clsag, bulletproof_plus, base_fee, fee_percent, fixed_fee, fee_quantization_mask, token_ins, token_outs);
      }

      std::unordered_map<crypto::token_id, uint64_t> inputs_by_token, outputs_by_token;
      for (size_t idx: tx.selected_transfers)
        inputs_by_token[m_transfers[idx].get_token_id()] += m_transfers[idx].amount();
      for (const auto &o: tx.dsts)
        outputs_by_token[o.token_id] += o.amount;
      if (tx_params.tx_type == txtype::burn_token)
        outputs_by_token[tx_params.burn_token_id] += tx_params.burn_token_amount;

      if (subtract_fee_from_outputs.empty()) // if normal tx that doesn't subtract fees
      {
        outputs_by_token[crypto::null_tid] += needed_fee;
      }

      bool insufficient_inputs = false;
      for (const auto& [token_id, amount_out] : outputs_by_token)
      {
        if ((is_token_register_tx || is_token_mint_tx) && token_id != crypto::null_tid)
          continue;
        if (inputs_by_token[token_id] < amount_out)
        {
          insufficient_inputs = true;
          break;
        }
      }

      if (insufficient_inputs)
      {
        LOG_PRINT_L2("We don't have enough for the basic fee, switching to adding_fee");
        adding_fee = true;
        goto skip_tx;
      }

      LOG_PRINT_L2("Trying to create a tx now, with " << tx.dsts.size() << " outputs and " <<
        tx.selected_transfers.size() << " inputs");
      auto tx_dsts = tx.get_adjusted_dsts(needed_fee);
      // 1st time
      transfer_selected_rct(tx_dsts, tx.selected_transfers, fake_outs_count, outs, unlock_time, needed_fee, extra,
          test_tx, test_ptx, rct_config, tx_params);
      auto txBlob = t_serializable_object_to_blob(test_ptx.tx);
      needed_fee = calculate_fee(test_ptx.tx, txBlob.size(), base_fee, fee_percent, fixed_fee, fee_quantization_mask);

      // Depending on the mode, we take extra fees from either our change output or the destination outputs for which subtract_fee_from_outputs is true
      uint64_t output_available_for_fee = 0;
      bool tx_has_subtractable_output = false;
      for (size_t di = 0; di < tx.dsts.size(); ++di)
      {
        if (tx.dsts_are_fee_subtractable[di])
        {
          output_available_for_fee += tx.dsts[di].amount;
          tx_has_subtractable_output = true;
        }
      }
      if (!tx_has_subtractable_output)
      {
        output_available_for_fee = test_ptx.change_dts.amount;
      }
      available_for_fee = test_ptx.fee + output_available_for_fee + (!test_ptx.dust_added_to_fee ? test_ptx.dust : 0);
      LOG_PRINT_L2("Made a " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(available_for_fee) << " available for fee (" <<
        print_money(needed_fee) << " needed)");

      if (needed_fee > available_for_fee && !dsts.empty() && dsts[0].amount > 0)
      {
        // we don't have enough for the fee, but we've only partially paid the current address,
        // so we can take the fee from the paid amount, since we'll have to make another tx anyway
        std::vector<cryptonote::tx_destination_entry>::iterator i;
        i = std::find_if(tx.dsts.begin(), tx.dsts.end(),
          [&](const cryptonote::tx_destination_entry &d) {
            return d.token_id == dsts[0].token_id && !memcmp (&d.addr, &dsts[0].addr, sizeof(dsts[0].addr));
          });
        THROW_WALLET_EXCEPTION_IF(i == tx.dsts.end(), error::wallet_internal_error, "paid address not found in outputs");
        if (i->amount > needed_fee)
        {
          uint64_t new_paid_amount = i->amount /*+ test_ptx.fee*/ - needed_fee;
          LOG_PRINT_L2("Adjusting amount paid to " << get_account_address_as_str(m_nettype, i->is_subaddress, i->addr) << " from " <<
            print_money(i->amount) << " to " << print_money(new_paid_amount) << " to accommodate " <<
            print_money(needed_fee) << " fee");
          dsts[0].amount += i->amount - new_paid_amount;
          i->amount = new_paid_amount;
          test_ptx.fee = needed_fee;
          available_for_fee = needed_fee;
        }
      }

      if (needed_fee > available_for_fee)
      {
        LOG_PRINT_L2("We could not make a tx, switching to fee accumulation");

        adding_fee = true;
      }
      else
      {
        LOG_PRINT_L2("We made a tx, adjusting fee and saving it, we need " << print_money(needed_fee) << " and we have " << print_money(test_ptx.fee));
        size_t fee_tries;
        for (fee_tries = 0; fee_tries < 10 && needed_fee > test_ptx.fee; ++fee_tries) {
          tx_dsts = tx.get_adjusted_dsts(needed_fee);
          // 2nd time
          transfer_selected_rct(tx_dsts, tx.selected_transfers, fake_outs_count, outs, unlock_time, needed_fee, extra,
              test_tx, test_ptx, rct_config, tx_params);
          txBlob = t_serializable_object_to_blob(test_ptx.tx);
          needed_fee = calculate_fee(test_ptx.tx, txBlob.size(), base_fee, fee_percent, fixed_fee, fee_quantization_mask);
          LOG_PRINT_L2("Made an attempt at a  final " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(test_ptx.fee) <<
            " fee  and " << print_money(test_ptx.change_dts.amount) << " change");
        }

        THROW_WALLET_EXCEPTION_IF(fee_tries == 10, error::wallet_internal_error,
          "Too many attempts to raise pending tx fee to level of needed fee");

        LOG_PRINT_L2("Made a final " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(test_ptx.fee) <<
          " fee  and " << print_money(test_ptx.change_dts.amount) << " change");

        tx.tx = test_tx;
        tx.ptx = test_ptx;
        tx.weight = get_transaction_weight(test_tx, txBlob.size());
        tx.outs = outs;
        tx.needed_fee = test_ptx.fee;
        accumulated_fee += test_ptx.fee;
        accumulated_change += test_ptx.change_dts.amount;
        adding_fee = false;
        if (!dsts.empty())
        {
          LOG_PRINT_L2("We have more to pay, starting another tx");
          txes.push_back(TX());
          original_output_index = 0;
        }
      }
    }

skip_tx:
    // if unused_*_indices is empty while unused_*_indices_per_subaddr has multiple elements, and if we still have something to pay,
    // pop front of unused_*_indices_per_subaddr and have unused_*_indices point to the front of unused_*_indices_per_subaddr
    if ((!dsts.empty() && dsts[0].amount > 0) || adding_fee)
    {
      if (unused_transfers_indices->empty() && unused_transfers_indices_per_subaddr.size() > 1)
      {
        unused_transfers_indices_per_subaddr.erase(unused_transfers_indices_per_subaddr.begin());
        unused_transfers_indices = &unused_transfers_indices_per_subaddr[0].second;
      }
      if (unused_dust_indices->empty() && unused_dust_indices_per_subaddr.size() > 1)
      {
        unused_dust_indices_per_subaddr.erase(unused_dust_indices_per_subaddr.begin());
        unused_dust_indices = &unused_dust_indices_per_subaddr[0].second;
      }
    }
  }

  if (adding_fee)
  {
    LOG_PRINT_L1("We ran out of outputs while trying to gather final fee");
    THROW_WALLET_EXCEPTION_IF(1, error::tx_not_possible, unlocked_balance(subaddr_account, false,NULL,NULL), needed_money, accumulated_fee + needed_fee);
  }

  LOG_PRINT_L1("Done creating " << txes.size() << " transactions, " << print_money(accumulated_fee) <<
    " total fee, " << print_money(accumulated_change) << " total change");

  hwdev.set_mode(hw::device::mode::TRANSACTION_CREATE_REAL);
  for (auto &tx : txes)
  {
    // Convert burn percent into a fixed burn amount because this is the last place we can back out
    // the base fee that would apply at 100% (the actual fee here is that times the priority-based
    // fee percent)
    if (burning)
      tx_params.burn_fixed = burn_fixed + (tx.needed_fee - burn_fixed) * burn_percent / fee_percent;

    const auto tx_dsts = tx.get_adjusted_dsts(tx.needed_fee);
    cryptonote::transaction test_tx;
    pending_tx test_ptx;
    // 3rd time
    transfer_selected_rct(  tx_dsts,                    /* NOMOD std::vector<cryptonote::tx_destination_entry> dsts,*/
                            tx.selected_transfers,      /* const std::list<size_t> selected_transfers */
                            fake_outs_count,            /* CONST size_t fake_outputs_count, */
                            tx.outs,                    /* MOD   std::vector<std::vector<tools::wallet2::get_outs_entry>> &outs, */
                            unlock_time,                /* CONST uint64_t unlock_time,  */
                            tx.needed_fee,              /* CONST uint64_t fee, */
                            extra,                      /* const std::vector<uint8_t>& extra, */
                            test_tx,                    /* OUT   cryptonote::transaction& tx, */
                            test_ptx,                   /* OUT   cryptonote::transaction& tx, */
                            rct_config,
                            tx_params);
    auto txBlob = t_serializable_object_to_blob(test_ptx.tx);
    tx.tx = test_tx;
    tx.ptx = test_ptx;
    tx.weight = get_transaction_weight(test_tx, txBlob.size());
  }

  std::vector<wallet2::pending_tx> ptx_vector;
  for (std::vector<TX>::iterator i = txes.begin(); i != txes.end(); ++i)
  {
    TX &tx = *i;
    uint64_t tx_money = 0;
    for (size_t idx: tx.selected_transfers)
      tx_money += m_transfers[idx].amount();
    LOG_PRINT_L1("  Transaction " << (1+std::distance(txes.begin(), i)) << "/" << txes.size() <<
      " " << get_transaction_hash(tx.ptx.tx) << ": " << get_weight_string(tx.weight) << ", sending " << print_money(tx_money) << " in " << tx.selected_transfers.size() <<
      " outputs to " << tx.dsts.size() << " destination(s), including " <<
      print_money(tx.ptx.fee) << " fee, " << print_money(tx.ptx.change_dts.amount) << " change");
    ptx_vector.push_back(tx.ptx);
  }

  THROW_WALLET_EXCEPTION_IF(!sanity_check(ptx_vector, original_dsts, subtract_fee_from_outputs), error::wallet_internal_error, "Created transaction(s) failed sanity check");

  // if we made it this far, we're OK to actually send the transactions
  return ptx_vector;
}

bool wallet2::sanity_check(const std::vector<wallet2::pending_tx> &ptx_vector, std::vector<cryptonote::tx_destination_entry> dsts, const unique_index_container& subtract_fee_from_outputs) const
{
  MDEBUG("sanity_check: " << ptx_vector.size() << " txes, " << dsts.size() << " destinations, subtract_fee_from_outputs " <<
    (subtract_fee_from_outputs.size() ? "enabled" : "disabled"));

  hw::device &hwdev = m_account.get_device();

  THROW_WALLET_EXCEPTION_IF(ptx_vector.empty(), error::wallet_internal_error, "No transactions");
  THROW_WALLET_EXCEPTION_IF(!subtract_fee_from_outputs.empty() && ptx_vector.size() != 1,
    error::wallet_internal_error, "feature subtractfeefrom not supported for split transactions");

  // For destinations from where the fee is subtracted, the required amount has to be at least
  // target amount - (tx fee / num_subtractable + 1). +1 since fee might not be evenly divisble by
  // the number of subtractble destinations. For non-subtractable destinations, we need at least
  // the target amount.
  const size_t num_subtractable_dests = subtract_fee_from_outputs.size();
  const uint64_t fee0 = ptx_vector[0].fee;
  const uint64_t subtractable_fee_deduction = fee0 / std::max<size_t>(num_subtractable_dests, 1) + 1;

  // check every party in there does receive at least the required amount
  std::unordered_map<account_public_address, std::pair<uint64_t, bool>> required;
  for (size_t i = 0; i < dsts.size(); ++i)
  {
    const cryptonote::tx_destination_entry& d = dsts[i];
    if(d.is_zyphora())
      continue;
    const bool dest_is_subtractable = subtract_fee_from_outputs.count(i);
    const uint64_t fee_deduction = dest_is_subtractable ? subtractable_fee_deduction : 0;
    const uint64_t required_amount = d.amount - std::min(fee_deduction, d.amount);
    required[d.addr].first += required_amount;
    required[d.addr].second = d.is_subaddress;
  }

  // add change
  uint64_t change = 0;
  for (const auto &ptx: ptx_vector)
  {
    for (size_t idx: ptx.selected_transfers)
      change += m_transfers[idx].amount();
    change -= ptx.fee;
  }
  for (const auto &r: required)
    change -= r.second.first;
  MDEBUG("Adding " << cryptonote::print_money(change) << " expected change");

  // for all txes that have actual change, check change is coming back to the sending wallet
  for (const pending_tx &ptx: ptx_vector)
  {
    if (ptx.change_dts.amount == 0)
      continue;
    THROW_WALLET_EXCEPTION_IF(m_subaddresses.find(ptx.change_dts.addr.m_spend_public_key) == m_subaddresses.end(),
         error::wallet_internal_error, "Change address is not ours");
    required[ptx.change_dts.addr].first += ptx.change_dts.amount;
    required[ptx.change_dts.addr].second = ptx.change_dts.is_subaddress;
  }

  for (const auto &r: required)
  {
    const account_public_address &address = r.first;
    const crypto::public_key &view_pkey = address.m_view_public_key;

    uint64_t total_received = 0;
    for (const auto &ptx: ptx_vector)
    {
      uint64_t received = 0;
      try
      {
        std::string proof = get_tx_proof(ptx.tx, ptx.tx_key, ptx.additional_tx_keys, address, r.second.second, "automatic-sanity-check");
        std::map<crypto::token_id, uint64_t> token_received;
        check_tx_proof(ptx.tx, address, r.second.second, "automatic-sanity-check", proof, received, token_received);
      }
      catch (const std::exception &e) { received = 0; }
      total_received += received;
    }

    std::stringstream ss;
    ss << "Total received by " << cryptonote::get_account_address_as_str(m_nettype, r.second.second, address) << ": "
        << cryptonote::print_money(total_received) << ", expected " << cryptonote::print_money(r.second.first);
    MDEBUG(ss.str());
    THROW_WALLET_EXCEPTION_IF(total_received < r.second.first, error::wallet_internal_error, ss.str());
  }

  return true;
}

std::vector<wallet2::pending_tx> wallet2::create_transactions_all(uint64_t below, const cryptonote::account_public_address &address, bool is_subaddress, const size_t outputs, const size_t fake_outs_count, const uint64_t unlock_time, uint32_t priority, const std::vector<uint8_t>& extra, uint32_t subaddr_account, std::set<uint32_t> subaddr_indices, std::optional<crypto::token_id> requested_token_id, cryptonote::txtype tx_type, sweep_selection_mode selection_mode)
{
  std::vector<size_t> unused_transfers_indices;
  std::vector<size_t> unused_dust_indices;
  std::vector<size_t> preselected_token_inputs;

  THROW_WALLET_EXCEPTION_IF(unlocked_balance(subaddr_account, false,NULL,NULL) == 0, error::wallet_internal_error, "No unlocked balance in the entire wallet");

  if (requested_token_id)
  {
    // in a token sweep, `below` must already be given in this token's atomic units
    // (the CLI scales the typed threshold by the chain-verified decimal point)
    std::map<uint32_t, std::vector<size_t>> token_indices_per_subaddr;
    std::map<uint32_t, std::pair<std::vector<size_t>, std::vector<size_t>>> native_fee_indices_per_subaddr;
    bool fund_found = false;
    for (size_t i = 0; i < m_transfers.size(); ++i)
    {
      const transfer_details& td = m_transfers[i];
      if (!is_spent(td, false) && !td.m_frozen && !td.m_key_image_partial && is_transfer_unlocked(td) &&
          td.m_subaddr_index.major == subaddr_account &&
          (subaddr_indices.empty() || subaddr_indices.count(td.m_subaddr_index.minor) == 1))
      {
        fund_found = true;
        if (td.m_tx.version > txversion::v1)
        {
          if (td.m_token_id == *requested_token_id && td.is_rct())
          {
            if (below == 0 || td.amount() < below)
              token_indices_per_subaddr[td.m_subaddr_index.minor].push_back(i);
          }
          else if (td.m_token_id == crypto::null_tid)
          {
            if (td.is_rct())
              native_fee_indices_per_subaddr[td.m_subaddr_index.minor].first.push_back(i);
            else
              native_fee_indices_per_subaddr[td.m_subaddr_index.minor].second.push_back(i);
          }
        }
      }
    }

    THROW_WALLET_EXCEPTION_IF(!fund_found, error::wallet_internal_error, "No unlocked balance in the specified subaddress(es)");
    THROW_WALLET_EXCEPTION_IF(token_indices_per_subaddr.empty(), error::wallet_internal_error, "The smallest amount found is not below the specified threshold");

    if (subaddr_indices.empty())
    {
      if (token_indices_per_subaddr.count(0) == 1 && token_indices_per_subaddr.size() > 1)
        token_indices_per_subaddr.erase(0);
      // prefer a subaddress that also holds unlocked BDX to pay the fee, so the sweep
      // does not fail by randomly picking one that cannot pay for itself
      std::map<uint32_t, std::vector<size_t>> fee_capable;
      for (const auto& [minor_index, token_indices] : token_indices_per_subaddr)
        if (native_fee_indices_per_subaddr.count(minor_index) == 1)
          fee_capable.emplace(minor_index, token_indices);
      auto& pick_from = fee_capable.empty() ? token_indices_per_subaddr : fee_capable;
      auto i = pick_from.begin();
      std::advance(i, crypto::rand_idx(pick_from.size()));
      preselected_token_inputs = i->second;
      auto native_it = native_fee_indices_per_subaddr.find(i->first);
      if (native_it != native_fee_indices_per_subaddr.end())
      {
        unused_transfers_indices = native_it->second.first;
        unused_dust_indices = native_it->second.second;
      }
      LOG_PRINT_L2("Spending token from subaddress index " << i->first);
    }
    else
    {
      for (const auto& [minor_index, token_indices] : token_indices_per_subaddr)
      {
        preselected_token_inputs.insert(preselected_token_inputs.end(), token_indices.begin(), token_indices.end());
        const auto native_it = native_fee_indices_per_subaddr.find(minor_index);
        if (native_it != native_fee_indices_per_subaddr.end())
        {
          unused_transfers_indices.insert(unused_transfers_indices.end(), native_it->second.first.begin(), native_it->second.first.end());
          unused_dust_indices.insert(unused_dust_indices.end(), native_it->second.second.begin(), native_it->second.second.end());
        }
        LOG_PRINT_L2("Spending token from subaddress index " << minor_index);
      }
    }

    return create_transactions_from(address, is_subaddress, outputs, unused_transfers_indices, unused_dust_indices, fake_outs_count, unlock_time, priority, extra, requested_token_id, tx_type, std::move(preselected_token_inputs));
  }
  else if (selection_mode == sweep_selection_mode::native_and_all_tokens)
  {
    std::map<uint32_t, std::pair<std::vector<size_t>, std::vector<size_t>>> native_indices_per_subaddr;
    std::map<uint32_t, std::vector<size_t>> token_indices_per_subaddr;

    bool fund_found = false;
    for (size_t i = 0; i < m_transfers.size(); ++i)
    {
      const transfer_details& td = m_transfers[i];
      if (!is_spent(td, false) && !td.m_frozen && !td.m_key_image_partial && is_transfer_unlocked(td) &&
          td.m_subaddr_index.major == subaddr_account &&
          (subaddr_indices.empty() || subaddr_indices.count(td.m_subaddr_index.minor) == 1))
      {
        fund_found = true;
        if (td.m_tx.version <= txversion::v1)
          continue;

        if (td.m_token_id == crypto::null_tid)
        {
          // `below` is a BDX amount: apply it to native outputs only, token outputs
          // are in token units and must not be compared against it
          if (below != 0 && td.amount() >= below)
            continue;
          if (td.is_rct())
            native_indices_per_subaddr[td.m_subaddr_index.minor].first.push_back(i);
          else
            native_indices_per_subaddr[td.m_subaddr_index.minor].second.push_back(i);
        }
        else if (td.is_rct())
        {
          token_indices_per_subaddr[td.m_subaddr_index.minor].push_back(i);
        }
      }
    }

    THROW_WALLET_EXCEPTION_IF(!fund_found, error::wallet_internal_error, "No unlocked balance in the specified subaddress(es)");
    THROW_WALLET_EXCEPTION_IF(native_indices_per_subaddr.empty() && token_indices_per_subaddr.empty(), error::wallet_internal_error, "The smallest amount found is not below the specified threshold");

    if (subaddr_indices.empty())
    {
      // Only subaddresses holding native outputs can pay the sweep fee: a subaddress
      // holding nothing but token outputs (e.g. attacker-sent token dust) must not be
      // selectable, or the sweep deterministically fails to pay for itself
      std::set<uint32_t> candidate_subaddrs;
      for (const auto& [minor_index, _] : native_indices_per_subaddr)
        candidate_subaddrs.insert(minor_index);
      THROW_WALLET_EXCEPTION_IF(candidate_subaddrs.empty(), error::wallet_internal_error,
          "No unlocked BDX outputs available to pay the sweep fee");

      if (candidate_subaddrs.count(0) == 1 && candidate_subaddrs.size() > 1)
        candidate_subaddrs.erase(0);

      auto i = candidate_subaddrs.begin();
      std::advance(i, crypto::rand_idx(candidate_subaddrs.size()));
      const uint32_t minor_index = *i;

      const auto native_it = native_indices_per_subaddr.find(minor_index);
      if (native_it != native_indices_per_subaddr.end())
      {
        unused_transfers_indices = native_it->second.first;
        unused_dust_indices = native_it->second.second;
      }

      const auto token_it = token_indices_per_subaddr.find(minor_index);
      if (token_it != token_indices_per_subaddr.end())
        preselected_token_inputs = token_it->second;

      LOG_PRINT_L2("Spending native and tokens from subaddress index " << minor_index);
    }
    else
    {
      for (const auto& [minor_index, native_indices] : native_indices_per_subaddr)
      {
        unused_transfers_indices.insert(unused_transfers_indices.end(), native_indices.first.begin(), native_indices.first.end());
        unused_dust_indices.insert(unused_dust_indices.end(), native_indices.second.begin(), native_indices.second.end());
        LOG_PRINT_L2("Spending native from subaddress index " << minor_index);
      }
      for (const auto& [minor_index, token_indices] : token_indices_per_subaddr)
      {
        preselected_token_inputs.insert(preselected_token_inputs.end(), token_indices.begin(), token_indices.end());
        LOG_PRINT_L2("Spending tokens from subaddress index " << minor_index);
      }
    }

    THROW_WALLET_EXCEPTION_IF(!preselected_token_inputs.empty() && unused_transfers_indices.empty() && unused_dust_indices.empty(),
        error::wallet_internal_error,
        "The selected subaddresses hold token outputs but no unlocked BDX to pay the sweep fee");

    // Consensus caps a token-carrying transaction at TX_BULLETPROOF_PLUS_MAX_OUTPUTS outputs,
    // and every token input of a sweep must fit in a single transaction: fail early with a
    // clear error instead of building a transaction the network would reject
    {
      std::set<crypto::token_id> token_ids;
      for (size_t idx : preselected_token_inputs)
        token_ids.insert(m_transfers[idx].m_token_id);
      const size_t estimated_outputs = token_ids.size() * outputs + outputs + 1 /* native change */;
      THROW_WALLET_EXCEPTION_IF(!token_ids.empty() && estimated_outputs > cryptonote::TX_BULLETPROOF_PLUS_MAX_OUTPUTS,
          error::wallet_internal_error,
          "Too many distinct tokens to sweep in one transaction (" + std::to_string(token_ids.size()) +
          "): sweep each token separately using a token-prefixed address");
    }

    return create_transactions_from(address, is_subaddress, outputs, unused_transfers_indices, unused_dust_indices, fake_outs_count, unlock_time, priority, extra, requested_token_id, tx_type, std::move(preselected_token_inputs));
  }
  else
  {
  std::map<uint32_t, std::pair<std::vector<size_t>, std::vector<size_t>>> unused_transfer_dust_indices_per_subaddr;

  // gather all dust and non-dust outputs of specified subaddress (if any) and below specified threshold (if any)
  bool fund_found = false;
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details& td = m_transfers[i];
    if (!is_spent(td, false) && !td.m_frozen && !td.m_key_image_partial && is_transfer_unlocked(td) && td.m_subaddr_index.major == subaddr_account && (subaddr_indices.empty() || subaddr_indices.count(td.m_subaddr_index.minor) == 1))
    {
      fund_found = true;
      if (below == 0 || td.amount() < below)
      {
        if (td.m_tx.version <= txversion::v1)
          continue;

        if (td.m_token_id == crypto::null_tid)
        {
          if (td.is_rct())
            unused_transfer_dust_indices_per_subaddr[td.m_subaddr_index.minor].first.push_back(i);
          else
            unused_transfer_dust_indices_per_subaddr[td.m_subaddr_index.minor].second.push_back(i);
        }
      }
    }
  }
  THROW_WALLET_EXCEPTION_IF(!fund_found, error::wallet_internal_error, "No unlocked balance in the specified subaddress(es)");
  THROW_WALLET_EXCEPTION_IF(unused_transfer_dust_indices_per_subaddr.empty(), error::wallet_internal_error, "The smallest amount found is not below the specified threshold");

  if (subaddr_indices.empty())
  {
    // in case subaddress index wasn't specified, choose non-empty subaddress randomly (with index=0 being chosen last)
    if (unused_transfer_dust_indices_per_subaddr.count(0) == 1 && unused_transfer_dust_indices_per_subaddr.size() > 1)
      unused_transfer_dust_indices_per_subaddr.erase(0);
    auto i = unused_transfer_dust_indices_per_subaddr.begin();
    std::advance(i, crypto::rand_idx(unused_transfer_dust_indices_per_subaddr.size()));
    unused_transfers_indices = i->second.first;
    unused_dust_indices = i->second.second;
    LOG_PRINT_L2("Spending native from subaddress index " << i->first);
  }
  else
  {
    for (const auto& p : unused_transfer_dust_indices_per_subaddr)
    {
      unused_transfers_indices.insert(unused_transfers_indices.end(), p.second.first.begin(), p.second.first.end());
      unused_dust_indices.insert(unused_dust_indices.end(), p.second.second.begin(), p.second.second.end());
      LOG_PRINT_L2("Spending native from subaddress index " << p.first);
    }
  }

  return create_transactions_from(address, is_subaddress, outputs, unused_transfers_indices, unused_dust_indices, fake_outs_count, unlock_time, priority, extra, requested_token_id, tx_type, std::move(preselected_token_inputs));
  }
}

std::vector<wallet2::pending_tx> wallet2::create_transactions_single(const crypto::key_image &ki, const cryptonote::account_public_address &address, bool is_subaddress, const size_t outputs, const size_t fake_outs_count, const uint64_t unlock_time, uint32_t priority, const std::vector<uint8_t>& extra, std::optional<crypto::token_id> requested_token_id, cryptonote::txtype tx_type)
{
  std::vector<size_t> unused_transfers_indices;
  std::vector<size_t> unused_dust_indices;
  std::vector<size_t> preselected_token_inputs;
  std::optional<uint32_t> forced_subaddr_account;
  // find output with the given key image
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details& td = m_transfers[i];
    const bool token_matches =
        requested_token_id ? td.m_token_id == *requested_token_id : td.m_token_id == crypto::null_tid;
    if (td.m_key_image_known && td.m_key_image == ki && token_matches &&
        !is_spent(td, false) && !td.m_frozen && is_transfer_unlocked(td))
    {
      if (requested_token_id)
      {
        preselected_token_inputs.push_back(i);
        forced_subaddr_account = td.m_subaddr_index.major;
      }
      else if (td.is_rct())
        unused_transfers_indices.push_back(i);
      else
        unused_dust_indices.push_back(i);
      break;
    }
  }

  if (!preselected_token_inputs.empty())
  {
    for (size_t i = 0; i < m_transfers.size(); ++i)
    {
      if (i == preselected_token_inputs.front())
        continue;

      const transfer_details& td = m_transfers[i];
      if (!is_spent(td, false) && !td.m_frozen && !td.m_key_image_partial && is_transfer_unlocked(td) &&
          td.m_subaddr_index.major == *forced_subaddr_account && td.m_token_id == crypto::null_tid)
      {
        if (td.is_rct())
          unused_transfers_indices.push_back(i);
        else
          unused_dust_indices.push_back(i);
      }
    }
  }

  return create_transactions_from(address, is_subaddress, outputs, unused_transfers_indices, unused_dust_indices, fake_outs_count, unlock_time, priority, extra, requested_token_id, tx_type, std::move(preselected_token_inputs));
}

std::vector<wallet2::pending_tx> wallet2::create_transactions_burn(const std::vector<crypto::key_image> &ki, const size_t outputs, const size_t fake_outs_count, const uint64_t unlock_time, uint32_t priority, const std::vector<uint8_t>& extra_base, cryptonote::txtype tx_type)
{
  std::vector<size_t> unused_transfers_indices;
  std::vector<size_t> unused_dust_indices;
  // find output with the given key image
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details& td = m_transfers[i];
    if (td.m_key_image_known && std::find(ki.begin(), ki.end(), td.m_key_image) != ki.end() && !is_spent(td, false) && !td.m_frozen && is_transfer_unlocked(td))
    {
      if (td.is_rct())
        unused_transfers_indices.push_back(i);
      else
        unused_dust_indices.push_back(i);
    }
  }

  //ensure device is let in NONE mode in any case
  hw::device &hwdev = m_account.get_device();
  std::unique_lock hwdev_lock{hwdev};
  hw::mode_resetter rst{hwdev};
  
  std::vector<cryptonote::tx_destination_entry> dsts;
  auto original_dsts = dsts;

  uint64_t accumulated_fee, accumulated_outputs, accumulated_change;
  struct TX {
    std::vector<size_t> selected_transfers;
    std::vector<cryptonote::tx_destination_entry> dsts;
    cryptonote::transaction tx;
    pending_tx ptx;
    size_t weight;
    uint64_t needed_fee;
    std::vector<std::vector<get_outs_entry>> outs;

    TX() : weight(0), needed_fee(0) {}
  };
  std::vector<TX> txes;
  uint64_t needed_fee, available_for_fee = 0;
  uint64_t upper_transaction_weight_limit = get_upper_transaction_weight_limit();
  std::vector<std::vector<get_outs_entry>> outs;

  auto hf_version = get_hard_fork_version();
  THROW_WALLET_EXCEPTION_IF(!hf_version, error::get_hard_fork_version_error, "Failed to query current hard fork version");

  const bool clsag = use_fork_rules(feature::CLSAG, 0);
  const bool bulletproof_plus = (*hf_version >= hf::hf20_bulletproof_plus) ? use_fork_rules(cryptonote::feature::BULLETPROOF_PLUS, 0) : false;
  const rct::RCTConfig rct_config{rct::RangeProofType::PaddedBulletproof, bulletproof_plus ? 4 : 3};
  const auto base_fee = get_base_fees();
  const uint64_t fee_percent = get_fee_percent(priority, tx_type);
  const uint64_t fee_quantization_mask = get_fee_quantization_mask();
  uint64_t fixed_fee = 0;
 
  beldex_construct_tx_params beldex_tx_params = tools::wallet2::construct_params(*hf_version, tx_type, priority);
  uint64_t burn_fixed = 0, burn_percent = 0;

  // Swap these out because we don't want them present for building intermediate temporary tx
  // calculations (which we don't actually use); we'll set them again at the end before we build the
  // real transactions.
  std::swap(burn_fixed, beldex_tx_params.burn_fixed);
  std::swap(burn_percent, beldex_tx_params.burn_percent);
  THROW_WALLET_EXCEPTION_IF(beldex_tx_params.hf_version < feature::FEE_BURNING, error::wallet_internal_error, "cannot construct transaction: cannot burn amounts under the current hard fork");
  {
    std::vector<uint8_t> extra_plus; // Copy and modified from input if modification needed
    extra_plus = extra_base;
    add_burned_amount_to_tx_extra(extra_plus, 0);
    fixed_fee += burn_fixed;
    THROW_WALLET_EXCEPTION_IF(burn_percent > fee_percent, error::wallet_internal_error, "invalid burn fees: cannot burn more than the tx fee");
  }
  LOG_PRINT_L2("Starting with " << unused_transfers_indices.size() << " non-dust outputs and " << unused_dust_indices.size() << " dust outputs");

  if (unused_dust_indices.empty() && unused_transfers_indices.empty())
    return std::vector<wallet2::pending_tx>();

  // start with an empty tx
  txes.push_back(TX());
  accumulated_fee = 0;
  accumulated_outputs = 0;
  accumulated_change = 0;
  needed_fee = 0;

  // while we have something to send
  hwdev.set_mode(hw::device::mode::TRANSACTION_CREATE_FAKE);
  while (!unused_dust_indices.empty() || !unused_transfers_indices.empty()) {
    TX &tx = txes.back();

    // get a random unspent output and use it to pay next chunk. We try to alternate
    // dust and non dust to ensure we never get with only dust, from which we might
    // get a tx that can't pay for itself
    // token-aware estimate inputs: a token burn spends zyphora inputs (much
    // heavier ZY_sig signatures) and emits up to `outputs` token destinations.
    const auto sweep_token_io = [&]() {
      auto [token_ins, token_outs] = count_token_inputs_outputs(m_transfers, tx.selected_transfers, tx.dsts);
      if (token_ins > 0)
        token_outs += outputs;
      return std::make_pair(token_ins, token_outs);
    };

    uint64_t fee_dust_threshold;
    {
      const auto [token_ins, token_outs] = sweep_token_io();
      const size_t probe_token_input = token_ins > 0 ? 1 : 0; // assume the next input matches the ones picked so far
      const uint64_t estimated_tx_weight_with_one_extra_output = estimate_tx_weight(tx.selected_transfers.size() + 1, fake_outs_count, tx.dsts.size()+1, extra_base.size(), clsag, bulletproof_plus,
          token_ins + probe_token_input, token_outs);
      fee_dust_threshold = calculate_fee_from_weight(base_fee, estimated_tx_weight_with_one_extra_output, outputs, fee_percent, fixed_fee, fee_quantization_mask);
    }

    size_t idx =
      unused_transfers_indices.empty()
        ? pop_best_value(unused_dust_indices, tx.selected_transfers)
      : unused_dust_indices.empty()
        ? pop_best_value(unused_transfers_indices, tx.selected_transfers)
      : ((tx.selected_transfers.size() & 1) || accumulated_outputs > fee_dust_threshold)
        ? pop_best_value(unused_dust_indices, tx.selected_transfers)
      : pop_best_value(unused_transfers_indices, tx.selected_transfers);

    const transfer_details &td = m_transfers[idx];
    LOG_PRINT_L2("Picking output " << idx << ", amount " << print_money(td.amount()));

    // add this output to the list to spend
    tx.selected_transfers.push_back(idx);
    uint64_t available_amount = td.amount();
    accumulated_outputs += available_amount;

    // clear any fake outs we'd already gathered, since we'll need a new set
    outs.clear();

    // here, check if we need to sent tx and start a new one
    LOG_PRINT_L2("Considering whether to create a tx now, " << tx.selected_transfers.size() << " inputs, tx limit "
      << upper_transaction_weight_limit);
    const auto [sweep_token_ins, sweep_token_outs] = sweep_token_io();
    const size_t estimated_rct_tx_weight = estimate_tx_weight(tx.selected_transfers.size(), fake_outs_count, tx.dsts.size() + 2, extra_base.size(), clsag, bulletproof_plus,
        sweep_token_ins, sweep_token_outs);
    bool try_tx = (unused_dust_indices.empty() && unused_transfers_indices.empty()) || ( estimated_rct_tx_weight >= tx_weight_target(upper_transaction_weight_limit));
    LOG_PRINT_L2("Accumulated_outputs : " << accumulated_outputs);
    if (try_tx) {
      cryptonote::transaction test_tx;
      pending_tx test_ptx;

      const size_t num_outputs = get_num_outputs(tx.dsts, m_transfers, tx.selected_transfers, beldex_tx_params);
      needed_fee = estimate_fee(tx.selected_transfers.size(), fake_outs_count, num_outputs, extra_base.size(), clsag, bulletproof_plus, base_fee, fee_percent, fixed_fee, fee_quantization_mask,
          sweep_token_ins, sweep_token_outs);

      // add N - 1 outputs for correct initial fee estimation
      for (size_t i = 0; i < ((outputs > 1) ? outputs - 1 : outputs); ++i)
        tx.dsts.push_back(tx_destination_entry(0, account_public_address{}, false));

      LOG_PRINT_L2("Trying to create a tx now, with " << tx.dsts.size() << " destinations and " <<
        tx.selected_transfers.size() << " outputs");
      transfer_selected_rct(tx.dsts, tx.selected_transfers, fake_outs_count, outs, unlock_time, needed_fee, extra_base,
          test_tx, test_ptx, rct_config, beldex_tx_params);
      auto txBlob = t_serializable_object_to_blob(test_ptx.tx);
      needed_fee = calculate_fee(test_ptx.tx, txBlob.size(), base_fee, fee_percent, fixed_fee, fee_quantization_mask);
      available_for_fee = test_ptx.fee + test_ptx.change_dts.amount;
      for (auto &dt: test_ptx.dests)
        available_for_fee += dt.amount;
      LOG_PRINT_L2("Made a " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(available_for_fee) << " available for fee (" <<
        print_money(needed_fee) << " needed)");
      THROW_WALLET_EXCEPTION_IF(needed_fee > available_for_fee, error::wallet_internal_error, "Transaction cannot pay for itself");

      do {
        LOG_PRINT_L2("We made a tx, adjusting fee and saving it");
        // distribute total transferred amount between outputs
        uint64_t amount_burned = available_for_fee - needed_fee;
        fixed_fee = amount_burned;
        needed_fee += fixed_fee;
        uint64_t dt_amount = 0;
        for (auto &dt: tx.dsts)
        {
          dt.amount = dt_amount;
        }
        beldex_tx_params.burn_fixed = amount_burned;
        transfer_selected_rct(tx.dsts, tx.selected_transfers, fake_outs_count, outs, unlock_time, needed_fee, extra_base,
            test_tx, test_ptx, rct_config, beldex_tx_params);
        txBlob = t_serializable_object_to_blob(test_ptx.tx);
        needed_fee = calculate_fee(test_ptx.tx, txBlob.size(), base_fee, fee_percent, fixed_fee, fee_quantization_mask);
        LOG_PRINT_L2("Made an attempt at a final " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(test_ptx.fee) <<
          " fee " << print_money(needed_fee) << " needed fee " << "and " << print_money(test_ptx.change_dts.amount) << " change");
      } while (false);

      LOG_PRINT_L2("Made a final " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(test_ptx.fee) <<
        " fee  and " << print_money(test_ptx.change_dts.amount) << " change");

      tx.tx = test_tx;
      tx.ptx = test_ptx;
      tx.weight = get_transaction_weight(test_tx, txBlob.size());
      tx.outs = outs;
      tx.needed_fee = test_ptx.fee;
      accumulated_fee += test_ptx.fee;
      accumulated_change += test_ptx.change_dts.amount;
      if (!unused_transfers_indices.empty() || !unused_dust_indices.empty())
      {
        LOG_PRINT_L2("We have more to pay, starting another tx");
        txes.push_back(TX());
      }
    }
  }

  LOG_PRINT_L1("Done creating " << txes.size() << " transactions, " << print_money(accumulated_fee) <<
    " total fee, " << print_money(accumulated_change) << " total change");
  hwdev.set_mode(hw::device::mode::TRANSACTION_CREATE_REAL);
  for (auto &tx : txes)
  {
    cryptonote::transaction test_tx;
    pending_tx test_ptx;
    transfer_selected_rct(tx.dsts, tx.selected_transfers, fake_outs_count, tx.outs, unlock_time, tx.needed_fee, extra_base, test_tx, test_ptx, rct_config, beldex_tx_params);
    auto txBlob = t_serializable_object_to_blob(test_ptx.tx);
    tx.tx = test_tx;
    tx.ptx = test_ptx;
    tx.weight = get_transaction_weight(test_tx, txBlob.size());
  }
  std::vector<wallet2::pending_tx> ptx_vector;
  for (std::vector<TX>::iterator i = txes.begin(); i != txes.end(); ++i)
  {
    TX &tx = *i;
    uint64_t tx_money = 0;
    for (size_t idx: tx.selected_transfers)
      tx_money += m_transfers[idx].amount();
    LOG_PRINT_L1("  Transaction " << (1+std::distance(txes.begin(), i)) << "/" << txes.size() <<
      " " << get_transaction_hash(tx.ptx.tx) << ": " << get_weight_string(tx.weight) << ", sending " << print_money(tx_money) << " in " << tx.selected_transfers.size() <<
      " outputs to " << tx.dsts.size() << " destination(s), including " <<
      print_money(tx.ptx.fee) << " fee, " << print_money(tx.ptx.change_dts.amount) << " change");
    ptx_vector.push_back(tx.ptx);
  }
  THROW_WALLET_EXCEPTION_IF(!sanity_check(ptx_vector, original_dsts), error::wallet_internal_error, "Created transaction(s) failed sanity check");
  // if we made it this far, we're OK to actually send the transactions
  return ptx_vector;
}

std::vector<wallet2::pending_tx> wallet2::create_transactions_from(const cryptonote::account_public_address &address, bool is_subaddress, const size_t outputs, std::vector<size_t> unused_transfers_indices, std::vector<size_t> unused_dust_indices, const size_t fake_outs_count, const uint64_t unlock_time, uint32_t priority, const std::vector<uint8_t>& extra_base, std::optional<crypto::token_id> requested_token_id, cryptonote::txtype tx_type, std::vector<size_t> preselected_token_inputs)
{
  //ensure device is let in NONE mode in any case
  hw::device &hwdev = m_account.get_device();
  std::unique_lock hwdev_lock{hwdev};
  hw::mode_resetter rst{hwdev};

  uint64_t accumulated_fee, accumulated_outputs, accumulated_change;
  struct TX {
    std::vector<size_t> selected_transfers;
    std::vector<cryptonote::tx_destination_entry> dsts;
    cryptonote::transaction tx;
    pending_tx ptx;
    size_t weight;
    uint64_t needed_fee;
    std::vector<std::vector<get_outs_entry>> outs;
    std::unordered_map<crypto::token_id, uint64_t> token_amounts; // token inputs seeded into this tx, keyed by token id

    TX() : weight(0), needed_fee(0) {}
  };
  std::vector<TX> txes;
  uint64_t needed_fee, available_for_fee = 0;
  uint64_t upper_transaction_weight_limit = get_upper_transaction_weight_limit();
  std::vector<std::vector<get_outs_entry>> outs;
  const bool token_sweep_mode = !preselected_token_inputs.empty();
  const bool mixed_token_native_sweep = token_sweep_mode && !requested_token_id.has_value();
  // In a pure token sweep the native inputs are fee candidates only: pick just enough of
  // them to cover the fee instead of spending (and relinking) the whole BDX balance
  const bool token_only_sweep = token_sweep_mode && requested_token_id.has_value();
  uint64_t preselected_token_amount = 0;
  std::unordered_map<crypto::token_id, uint64_t> preselected_token_amounts;

  auto hf_version = get_hard_fork_version();
  THROW_WALLET_EXCEPTION_IF(!hf_version, error::get_hard_fork_version_error, "Failed to query current hard fork version");

  const bool clsag = use_fork_rules(feature::CLSAG, 0);
  const bool bulletproof_plus = (*hf_version >= hf::hf20_bulletproof_plus) ? use_fork_rules(cryptonote::feature::BULLETPROOF_PLUS, 0) : false;
  const rct::RCTConfig rct_config{rct::RangeProofType::PaddedBulletproof, bulletproof_plus ? 4 : 3};
  const auto base_fee = get_base_fees();
  const uint64_t fee_percent = get_fee_percent(priority, tx_type);
  const uint64_t fee_quantization_mask = get_fee_quantization_mask();
  uint64_t fixed_fee = 0;

  beldex_construct_tx_params beldex_tx_params = tools::wallet2::construct_params(*hf_version, tx_type, priority);
  uint64_t burn_fixed = 0, burn_percent = 0;
  // Swap these out because we don't want them present for building intermediate temporary tx
  // calculations (which we don't actually use); we'll set them again at the end before we build the
  // real transactions.
  std::swap(burn_fixed, beldex_tx_params.burn_fixed);
  std::swap(burn_percent, beldex_tx_params.burn_percent);
  bool burning = burn_fixed || burn_percent;
  THROW_WALLET_EXCEPTION_IF(burning && beldex_tx_params.hf_version < feature::FEE_BURNING, error::wallet_internal_error, "cannot construct transaction: cannot burn amounts under the current hard fork");
  std::vector<uint8_t> extra_plus; // Copy and modified from input if modification needed
  const std::vector<uint8_t> &extra = burning ? extra_plus : extra_base;
  if (burning)
  {
    extra_plus = extra_base;
    add_burned_amount_to_tx_extra(extra_plus, 0);
    fixed_fee += burn_fixed;
    THROW_WALLET_EXCEPTION_IF(burn_percent > fee_percent, error::wallet_internal_error, "invalid burn fees: cannot burn more than the tx fee");
  }

  LOG_PRINT_L2("Starting with " << unused_transfers_indices.size() << " non-dust outputs and " << unused_dust_indices.size() << " dust outputs");

  if (token_sweep_mode)
  {
    for (size_t idx : preselected_token_inputs)
    {
      THROW_WALLET_EXCEPTION_IF(idx >= m_transfers.size(), error::wallet_internal_error,
          "preselected token input index out of range");
      const transfer_details& td = m_transfers[idx];
      THROW_WALLET_EXCEPTION_IF(preselected_token_amount > std::numeric_limits<uint64_t>::max() - td.amount(),
          error::wallet_internal_error, "token sweep amount overflow");
      preselected_token_amount += td.amount();
      THROW_WALLET_EXCEPTION_IF(td.m_token_id == crypto::null_tid, error::wallet_internal_error,
          "preselected token input is native");
      if (requested_token_id)
      {
        THROW_WALLET_EXCEPTION_IF(td.m_token_id != *requested_token_id, error::wallet_internal_error,
            "preselected input token id does not match requested token");
      }
      preselected_token_amounts[td.m_token_id] += td.amount();
    }
  }

  if (unused_dust_indices.empty() && unused_transfers_indices.empty() && !token_sweep_mode)
    return std::vector<wallet2::pending_tx>();

  // start with an empty tx
  txes.push_back(TX());
  accumulated_fee = 0;
  accumulated_outputs = 0;
  accumulated_change = 0;
  needed_fee = 0;
  if (token_sweep_mode)
  {
    txes.back().selected_transfers.insert(txes.back().selected_transfers.end(), preselected_token_inputs.begin(), preselected_token_inputs.end());
    txes.back().token_amounts = preselected_token_amounts;
  }

  // while we have something to send
  hwdev.set_mode(hw::device::mode::TRANSACTION_CREATE_FAKE);
  bool attempt_token_sweep_without_native_fee_input = token_sweep_mode && unused_dust_indices.empty() && unused_transfers_indices.empty();
  while (attempt_token_sweep_without_native_fee_input || !unused_dust_indices.empty() || !unused_transfers_indices.empty()) {
    TX &tx = txes.back();
    if (attempt_token_sweep_without_native_fee_input)
      attempt_token_sweep_without_native_fee_input = false;

    // token-aware estimate inputs: zyphora inputs/outputs carry much heavier
    // signatures and proofs than native ones, so their counts must feed the
    // weight estimate or token sweeps overfill the tx past the weight limit.
    const auto sweep_token_io = [&]() {
      auto [token_ins, token_outs] = count_token_inputs_outputs(m_transfers, tx.selected_transfers, tx.dsts);
      if (token_ins > 0 && token_outs <= 1)
        token_outs += outputs; // sweep destinations not yet materialized in tx.dsts
      return std::make_pair(token_ins, token_outs);
    };

    // get a random unspent output and use it to pay next chunk. We try to alternate
    // dust and non dust to ensure we never get with only dust, from which we might
    // get a tx that can't pay for itself
    if (!unused_dust_indices.empty() || !unused_transfers_indices.empty())
    {
      uint64_t fee_dust_threshold;
      {
        const auto [token_ins, token_outs] = sweep_token_io();
        const size_t probe_token_input = token_ins > 0 ? 1 : 0; // assume the next input matches the ones picked so far
        const uint64_t estimated_tx_weight_with_one_extra_output = estimate_tx_weight(tx.selected_transfers.size() + 1, fake_outs_count, tx.dsts.size()+1, extra.size(), clsag, bulletproof_plus,
            token_ins + probe_token_input, token_outs);
        fee_dust_threshold = calculate_fee_from_weight(base_fee, estimated_tx_weight_with_one_extra_output, outputs, fee_percent, fixed_fee, fee_quantization_mask);
      }

      size_t idx =
        unused_transfers_indices.empty()
          ? pop_best_value(unused_dust_indices, tx.selected_transfers)
        : unused_dust_indices.empty()
          ? pop_best_value(unused_transfers_indices, tx.selected_transfers)
        : ((tx.selected_transfers.size() & 1) || accumulated_outputs > fee_dust_threshold)
          ? pop_best_value(unused_dust_indices, tx.selected_transfers)
          : pop_best_value(unused_transfers_indices, tx.selected_transfers);

      const transfer_details &td = m_transfers[idx];
      LOG_PRINT_L2("Picking output " << idx << ", amount " << print_money(td.amount()));

      // add this output to the list to spend
      tx.selected_transfers.push_back(idx);
      uint64_t available_amount = td.amount();
      accumulated_outputs += available_amount;

      // clear any fake outs we'd already gathered, since we'll need a new set
      outs.clear();
    }

    // here, check if we need to sent tx and start a new one
    LOG_PRINT_L2("Considering whether to create a tx now, " << tx.selected_transfers.size() << " inputs, tx limit "
      << upper_transaction_weight_limit);
    const auto [sweep_token_ins, sweep_token_outs] = sweep_token_io();
    const size_t estimated_rct_tx_weight = estimate_tx_weight(tx.selected_transfers.size(), fake_outs_count, tx.dsts.size() + 2, extra.size(), clsag, bulletproof_plus,
        sweep_token_ins, sweep_token_outs);
    bool try_tx = (unused_dust_indices.empty() && unused_transfers_indices.empty()) || ( estimated_rct_tx_weight >= tx_weight_target(upper_transaction_weight_limit));
    if (token_only_sweep && !try_tx)
    {
      // the native inputs only pay the fee: stop adding more once the estimated fee is covered
      const uint64_t estimated_sweep_fee = estimate_fee(tx.selected_transfers.size(), fake_outs_count, outputs + 1 /* native change */, extra.size(), clsag, bulletproof_plus,
          base_fee, fee_percent, fixed_fee, fee_quantization_mask, sweep_token_ins, sweep_token_outs);
      try_tx = accumulated_outputs >= estimated_sweep_fee;
    }

    if (try_tx) {
      cryptonote::transaction test_tx;
      pending_tx test_ptx;

      const size_t num_outputs = get_num_outputs(tx.dsts, m_transfers, tx.selected_transfers, beldex_tx_params);
      needed_fee = estimate_fee(tx.selected_transfers.size(), fake_outs_count, num_outputs, extra.size(), clsag, bulletproof_plus, base_fee, fee_percent, fixed_fee, fee_quantization_mask,
          sweep_token_ins, sweep_token_outs);

      tx.dsts.clear();
      // only the tx seeded with the token inputs carries the token destinations; a
      // follow-up tx of a mixed sweep sweeps the remaining native outputs only
      const bool tx_has_token_inputs = !tx.token_amounts.empty();
      if (tx_has_token_inputs)
      {
        if (mixed_token_native_sweep)
        {
          for (size_t i = 0; i < ((outputs > 1) ? outputs - 1 : outputs); ++i)
            tx.dsts.push_back(tx_destination_entry(1, address, is_subaddress));

          for (const auto& [token_id, total_amount] : tx.token_amounts)
          {
            uint64_t amount_remaining = total_amount;
            const uint64_t base_amount = total_amount / outputs;
            const uint64_t residue = total_amount % outputs;
            for (size_t i = 0; i < outputs; ++i)
            {
              tx.dsts.push_back(tx_destination_entry(0, address, is_subaddress));
              tx.dsts.back().amount = base_amount + (i < residue ? 1 : 0);
              tx.dsts.back().token_id = token_id;
              amount_remaining -= tx.dsts.back().amount;
            }
            THROW_WALLET_EXCEPTION_IF(amount_remaining != 0, error::wallet_internal_error,
                "token sweep amount split mismatch");
          }
        }
        else
        {
          uint64_t tx_token_amount = 0;
          for (const auto& [token_id, amount] : tx.token_amounts)
            tx_token_amount += amount;
          uint64_t amount_remaining = tx_token_amount;
          const uint64_t base_amount = tx_token_amount / outputs;
          const uint64_t residue = tx_token_amount % outputs;
          for (size_t i = 0; i < outputs; ++i)
          {
            tx.dsts.push_back(tx_destination_entry(0, address, is_subaddress));
            tx.dsts.back().amount = base_amount + (i < residue ? 1 : 0);
            tx.dsts.back().token_id = *requested_token_id;
            amount_remaining -= tx.dsts.back().amount;
          }
          THROW_WALLET_EXCEPTION_IF(amount_remaining != 0, error::wallet_internal_error,
              "token sweep amount split mismatch");
        }
      }
      else
      {
        // add N - 1 outputs for correct initial fee estimation
        for (size_t i = 0; i < ((outputs > 1) ? outputs - 1 : outputs); ++i)
        {
          tx.dsts.push_back(tx_destination_entry(1, address, is_subaddress));
          if (requested_token_id)
            tx.dsts.back().token_id = *requested_token_id;
        }
      }

      LOG_PRINT_L2("Trying to create a tx now, with " << tx.dsts.size() << " destinations and " <<
        tx.selected_transfers.size() << " outputs");
      transfer_selected_rct(tx.dsts, tx.selected_transfers, fake_outs_count, outs, unlock_time, needed_fee, extra,
          test_tx, test_ptx, rct_config, beldex_tx_params);
      auto txBlob = t_serializable_object_to_blob(test_ptx.tx);
      needed_fee = calculate_fee(test_ptx.tx, txBlob.size(), base_fee, fee_percent, fixed_fee, fee_quantization_mask);
      available_for_fee = test_ptx.fee + test_ptx.change_dts.amount;
      for (auto &dt: test_ptx.dests)
      {
        if (!token_sweep_mode || dt.token_id == crypto::null_tid)
          available_for_fee += dt.amount;
      }
      LOG_PRINT_L2("Made a " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(available_for_fee) << " available for fee (" <<
        print_money(needed_fee) << " needed)");

      // add last output, missed for fee estimation
      if ((mixed_token_native_sweep || !token_sweep_mode) && outputs > 1)
      {
        tx.dsts.push_back(tx_destination_entry(1, address, is_subaddress));
      }

      if (token_only_sweep && needed_fee > available_for_fee &&
          (!unused_transfers_indices.empty() || !unused_dust_indices.empty()))
      {
        // the native inputs picked so far don't cover the fee: pick another instead of failing
        LOG_PRINT_L2("Native inputs don't cover the sweep fee yet (" << print_money(available_for_fee) <<
            " of " << print_money(needed_fee) << "), picking another");
        continue;
      }

      THROW_WALLET_EXCEPTION_IF(needed_fee > available_for_fee, error::wallet_internal_error, "Transaction cannot pay for itself");

      do {
        LOG_PRINT_L2("We made a tx, adjusting fee and saving it");
        if (mixed_token_native_sweep || !token_sweep_mode)
        {
          // distribute total transferred amount between outputs
          uint64_t amount_transferred = available_for_fee - needed_fee;
          uint64_t dt_amount = amount_transferred / outputs;
          // residue is distributed as one atomic unit per output until it reaches zero
          uint64_t residue = amount_transferred % outputs;
          size_t native_outputs_assigned = 0;
          for (auto &dt: tx.dsts)
          {
            if (dt.token_id != crypto::null_tid)
              continue;
            uint64_t dt_residue = 0;
            if (residue > 0)
            {
              dt_residue = 1;
              residue -= 1;
            }
            dt.amount = dt_amount + dt_residue;
            ++native_outputs_assigned;
            if (native_outputs_assigned == outputs)
              break;
          }
        }
        transfer_selected_rct(tx.dsts, tx.selected_transfers, fake_outs_count, outs, unlock_time, needed_fee, extra,
            test_tx, test_ptx, rct_config, beldex_tx_params);
        txBlob = t_serializable_object_to_blob(test_ptx.tx);
        needed_fee = calculate_fee(test_ptx.tx, txBlob.size(), base_fee, fee_percent, fixed_fee, fee_quantization_mask);
        LOG_PRINT_L2("Made an attempt at a final " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(test_ptx.fee) <<
          " fee  and " << print_money(test_ptx.change_dts.amount) << " change");
      } while (needed_fee > test_ptx.fee);

      LOG_PRINT_L2("Made a final " << get_weight_string(test_ptx.tx, txBlob.size()) << " tx, with " << print_money(test_ptx.fee) <<
        " fee  and " << print_money(test_ptx.change_dts.amount) << " change");

      tx.tx = test_tx;
      tx.ptx = test_ptx;
      tx.weight = get_transaction_weight(test_tx, txBlob.size());
      tx.outs = outs;
      tx.needed_fee = test_ptx.fee;
      accumulated_fee += test_ptx.fee;
      accumulated_change += test_ptx.change_dts.amount;
      if (token_only_sweep)
      {
        // every token input is in this tx and the remaining native outputs were only
        // fee candidates: leave them unspent
        break;
      }
      if (!unused_transfers_indices.empty() || !unused_dust_indices.empty())
      {
        LOG_PRINT_L2("We have more to pay, starting another tx");
        txes.push_back(TX());
      }
    }
  }

  LOG_PRINT_L1("Done creating " << txes.size() << " transactions, " << print_money(accumulated_fee) <<
    " total fee, " << print_money(accumulated_change) << " total change");

  hwdev.set_mode(hw::device::mode::TRANSACTION_CREATE_REAL);
  for (auto &tx : txes)
  {
    // Convert burn percent into a fixed burn amount because this is the last place we can back out
    // the base fee that would apply at 100% (the actual fee here is that times the priority-based
    // fee percent)
    if (burning)
      beldex_tx_params.burn_fixed = burn_fixed + tx.needed_fee * burn_percent / fee_percent;

    cryptonote::transaction test_tx;
    pending_tx test_ptx;
    transfer_selected_rct(tx.dsts, tx.selected_transfers, fake_outs_count, tx.outs, unlock_time, tx.needed_fee, extra, test_tx, test_ptx, rct_config, beldex_tx_params);
    auto txBlob = t_serializable_object_to_blob(test_ptx.tx);
    tx.tx = test_tx;
    tx.ptx = test_ptx;
    tx.weight = get_transaction_weight(test_tx, txBlob.size());
  }

  std::vector<wallet2::pending_tx> ptx_vector;
  for (std::vector<TX>::iterator i = txes.begin(); i != txes.end(); ++i)
  {
    TX &tx = *i;
    uint64_t tx_money = 0;
    for (size_t idx: tx.selected_transfers)
      tx_money += m_transfers[idx].amount();
    LOG_PRINT_L1("  Transaction " << (1+std::distance(txes.begin(), i)) << "/" << txes.size() <<
      " " << get_transaction_hash(tx.ptx.tx) << ": " << get_weight_string(tx.weight) << ", sending " << print_money(tx_money) << " in " << tx.selected_transfers.size() <<
      " outputs to " << tx.dsts.size() << " destination(s), including " <<
      print_money(tx.ptx.fee) << " fee, " << print_money(tx.ptx.change_dts.amount) << " change");
    ptx_vector.push_back(tx.ptx);
  }

  uint64_t a = 0;
  for (const TX &tx: txes)
  {
    for (size_t idx: tx.selected_transfers)
    {
      const auto& td = m_transfers[idx];
      if (!token_sweep_mode)
        a += td.amount();
      else if (requested_token_id)
      {
        if (td.get_token_id() == *requested_token_id)
          a += td.amount();
      }
      else if (td.get_token_id() == crypto::null_tid)
        a += td.amount();
    }
    a -= tx.ptx.fee;
  }
  std::vector<cryptonote::tx_destination_entry> synthetic_dsts(1, cryptonote::tx_destination_entry("", a, address, is_subaddress));
  if (requested_token_id)
    synthetic_dsts.front().token_id = *requested_token_id;
  THROW_WALLET_EXCEPTION_IF(!sanity_check(ptx_vector, synthetic_dsts), error::wallet_internal_error, "Created transaction(s) failed sanity check");

  // if we made it this far, we're OK to actually send the transactions
  return ptx_vector;
}
//----------------------------------------------------------------------------------------------------
void wallet2::cold_tx_aux_import(const std::vector<pending_tx> & ptx, const std::vector<std::string> & tx_device_aux)
{
  CHECK_AND_ASSERT_THROW_MES(ptx.size() == tx_device_aux.size(), "TX aux has invalid size");
  for (size_t i = 0; i < ptx.size(); ++i){
    crypto::hash txid;
    txid = get_transaction_hash(ptx[i].tx);
    set_tx_device_aux(txid, tx_device_aux[i]);
  }
}
//----------------------------------------------------------------------------------------------------
void wallet2::cold_sign_tx(const std::vector<pending_tx>& ptx_vector, signed_tx_set &exported_txs, std::vector<cryptonote::address_parse_info> const &dsts_info, std::vector<std::string> & tx_device_aux)
{
  auto & hwdev = get_account().get_device();
  if (!hwdev.has_tx_cold_sign()){
    throw std::invalid_argument("Device does not support cold sign protocol");
  }

  unsigned_tx_set txs;
  for (auto &tx: ptx_vector)
  {
    txs.txes.push_back(get_construction_data_with_decrypted_short_payment_id(tx, m_account.get_device()));
  }
  txs.transfers = std::make_pair(0, m_transfers);

  auto dev_cold = dynamic_cast<::hw::device_cold*>(&hwdev);
  CHECK_AND_ASSERT_THROW_MES(dev_cold, "Device does not implement cold signing interface");

  auto hf_version = get_hard_fork_version();
  CHECK_AND_ASSERT_THROW_MES(hf_version, "Failed to query hard fork");

  hw::tx_aux_data aux_data;
  hw::wallet_shim wallet_shim;
  setup_shim(&wallet_shim, this);
  aux_data.tx_recipients = dsts_info;
  aux_data.bp_version = (*hf_version >= hf::hf20_bulletproof_plus)
        ? (use_fork_rules(cryptonote::feature::BULLETPROOF_PLUS, 0) ? 4 : 3)
        : (use_fork_rules(cryptonote::feature::CLSAG, 0) ? 3 : 2);

  aux_data.hard_fork = static_cast<uint8_t>(*hf_version);
  dev_cold->tx_sign(&wallet_shim, txs, exported_txs, aux_data);
  tx_device_aux = aux_data.tx_device_aux;

  MDEBUG("Signed tx data from hw: " << exported_txs.ptx.size() << " transactions");
  for (auto &c_ptx: exported_txs.ptx) LOG_PRINT_L0(cryptonote::obj_to_json_str(c_ptx.tx));
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::cold_key_image_sync(uint64_t &spent, uint64_t &unspent) {
  auto & hwdev = get_account().get_device();
  CHECK_AND_ASSERT_THROW_MES(hwdev.has_ki_cold_sync(), "Device does not support cold ki sync protocol");

  auto dev_cold = dynamic_cast<::hw::device_cold*>(&hwdev);
  CHECK_AND_ASSERT_THROW_MES(dev_cold, "Device does not implement cold signing interface");

  std::vector<std::pair<crypto::key_image, crypto::signature>> ski;
  hw::wallet_shim wallet_shim;
  setup_shim(&wallet_shim, this);

  dev_cold->ki_sync(&wallet_shim, m_transfers, ski);

  // Call rpc::IS_KEY_IMAGE_SPENT only if daemon is trusted.
  uint64_t import_res = import_key_images(ski, 0, spent, unspent, is_trusted_daemon());
  m_device_last_key_image_sync = time(NULL);

  return import_res;
}
//----------------------------------------------------------------------------------------------------
void wallet2::device_show_address(uint32_t account_index, uint32_t address_index, const std::optional<crypto::hash8> &payment_id)
{
  if (!key_on_device())
  {
    return;
  }

  auto & hwdev = get_account().get_device();
  hwdev.display_address(subaddress_index{account_index, address_index}, payment_id);
}
//----------------------------------------------------------------------------------------------------
void wallet2::get_hard_fork_info(uint8_t version, uint64_t &earliest_height) const
{
  if (!m_node_rpc_proxy.get_earliest_height(version, earliest_height))
    THROW_WALLET_EXCEPTION(tools::error::no_connection_to_daemon, __func__);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::use_fork_rules(hf version, uint64_t early_blocks) const
{
  // TODO: How to get fork rule info from light wallet node?
    if(m_light_wallet)
    return true;
  uint64_t height, earliest_height{0};
  if (!m_node_rpc_proxy.get_height(height))
    THROW_WALLET_EXCEPTION(tools::error::no_connection_to_daemon, __func__);

  if (!m_node_rpc_proxy.get_earliest_height(static_cast<uint8_t>(version), earliest_height))
    THROW_WALLET_EXCEPTION(tools::error::no_connection_to_daemon, __func__);

  bool close_enough = height >= earliest_height - early_blocks; // start using the rules that many blocks beforehand
  if (early_blocks > earliest_height) // Start using rules early if early_blocks would underflow earliest_height, in prev calc
    close_enough = true;

  if (close_enough)
    LOG_PRINT_L2("Using v" << (unsigned)version << " rules");
  else
    LOG_PRINT_L2("Not using v" << (unsigned)version << " rules");
  return close_enough;
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_upper_transaction_weight_limit() const
{
  if (m_upper_transaction_weight_limit > 0)
    return m_upper_transaction_weight_limit;
  return BLOCK_GRANTED_FULL_REWARD_ZONE_V5 / 2 - COINBASE_BLOB_RESERVED_SIZE;
}
//----------------------------------------------------------------------------------------------------
std::vector<size_t> wallet2::select_available_outputs(const std::function<bool(const transfer_details &td)> &f) const
{
  std::vector<size_t> outputs;
  size_t n = 0;
  for (transfer_container::const_iterator i = m_transfers.begin(); i != m_transfers.end(); ++i, ++n)
  {
    if (is_spent(*i, false))
      continue;
    if (i->m_frozen)
      continue;
    if (i->m_key_image_partial)
      continue;
    if (!is_transfer_unlocked(*i))
      continue;
    if (f(*i))
      outputs.push_back(n);
  }
  return outputs;
}
//----------------------------------------------------------------------------------------------------
std::vector<uint64_t> wallet2::get_unspent_amounts_vector(bool strict) const
{
  std::set<uint64_t> set;
  for (const auto &td: m_transfers)
  {
    if (!is_spent(td, strict) && !td.m_frozen)
      set.insert(td.is_rct() ? 0 : td.amount());
  }
  std::vector<uint64_t> vector;
  vector.reserve(set.size());
  for (const auto &i: set)
  {
    vector.push_back(i);
  }
  return vector;
}
//----------------------------------------------------------------------------------------------------
std::vector<size_t> wallet2::select_available_outputs_from_histogram(uint64_t count, bool atleast, bool unlocked, bool allow_rct)
{
  nlohmann::json req_params{
    {"amounts", get_unspent_amounts_vector(false)},
    {"min_count", count},
    {"max_count", 0},
    {"unlocked", unlocked},
    {"recent_cutoff", 0}
  };
  auto res = m_http_client.json_rpc("get_output_histogram", req_params);
  THROW_WALLET_EXCEPTION_IF(res["status"].get<std::string_view>() == rpc::STATUS_BUSY, error::daemon_busy, "get_output_histogram");
  THROW_WALLET_EXCEPTION_IF(res["status"].get<std::string_view>() != rpc::STATUS_OK, error::get_histogram_error, res["status"].get<std::string>());
  std::set<uint64_t> mixable;
  for (const auto &i: res["histogram"])
  {
    mixable.insert(i["amount"].get<uint64_t>());
  }

  return select_available_outputs([mixable, atleast, allow_rct](const transfer_details &td) {
    if (!allow_rct && td.is_rct())
      return false;
    const uint64_t amount = td.is_rct() ? 0 : td.amount();
    if (atleast) {
      if (mixable.find(amount) != mixable.end())
        return true;
    }
    else {
      if (mixable.find(amount) == mixable.end())
        return true;
    }
    return false;
  });
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_num_rct_outputs()
{
  nlohmann::json req_params{
    {"amounts", std::vector<uint64_t>{0}},
    {"min_count", 0},
    {"max_count", 0},
    {"unlocked", true},
    {"recent_cutoff", 0}
  };
  auto res = m_http_client.json_rpc("get_output_histogram", req_params);
  THROW_WALLET_EXCEPTION_IF(res["status"].get<std::string_view>() == rpc::STATUS_BUSY, error::daemon_busy, "get_output_histogram");
  THROW_WALLET_EXCEPTION_IF(res["status"].get<std::string_view>() != rpc::STATUS_OK, error::get_histogram_error, res["status"].get<std::string>());
  THROW_WALLET_EXCEPTION_IF(res["histogram"].size() != 1, error::get_histogram_error, "Expected exactly one response");
  THROW_WALLET_EXCEPTION_IF(res["histogram"][0]["amount"].get<uint64_t>() != 0, error::get_histogram_error, "Expected 0 amount");

  return res["histogram"][0]["total_instances"].get<uint64_t>();
}
//----------------------------------------------------------------------------------------------------
const wallet2::transfer_details &wallet2::get_transfer_details(size_t idx) const
{
  THROW_WALLET_EXCEPTION_IF(idx >= m_transfers.size(), error::wallet_internal_error, "Bad transfer index");
  return m_transfers[idx];
}
//----------------------------------------------------------------------------------------------------
std::vector<size_t> wallet2::select_available_unmixable_outputs(std::optional<crypto::token_id> requested_token_id)
{
  // request all outputs with not enough available mixins
  constexpr size_t min_mixin = 9;
  if (requested_token_id)
  {
    // Token outputs are confidential and do not participate in the legacy
    // amount-based unmixable histogram the same way native non-RCT outputs do.
    // For token sweep_unmixable we therefore select all unlocked outputs of the
    // requested token and let the no-decoy self-sweep consolidate them.
    return select_available_outputs([&requested_token_id](const transfer_details &td) {
      return td.is_rct() && td.m_token_id == *requested_token_id;
    });
  }

  auto outputs = select_available_outputs_from_histogram(min_mixin + 1, false, true, false);
  outputs.erase(std::remove_if(outputs.begin(), outputs.end(),
      [this](size_t idx) { return m_transfers[idx].m_token_id != crypto::null_tid; }),
      outputs.end());
  return outputs;
}
//----------------------------------------------------------------------------------------------------
std::vector<size_t> wallet2::select_available_mixable_outputs()
{
  // request all outputs with at least 10nstances, so we can use mixin 9 with
  constexpr size_t min_mixin = 9;
  return select_available_outputs_from_histogram(min_mixin + 1, true, true, true);
}
//----------------------------------------------------------------------------------------------------
std::vector<wallet2::pending_tx> wallet2::create_unmixable_sweep_transactions(std::optional<crypto::token_id> requested_token_id)
{
  const auto base_fee  = get_base_fees();

  // may throw
  std::vector<size_t> unmixable_outputs = select_available_unmixable_outputs(requested_token_id);
  size_t num_dust_outputs = unmixable_outputs.size();

  if (num_dust_outputs == 0)
  {
    return std::vector<wallet2::pending_tx>();
  }

  if (requested_token_id)
  {
    std::vector<size_t> native_fee_transfer_outputs, native_fee_dust_outputs;
    for (size_t i = 0; i < m_transfers.size(); ++i)
    {
      const transfer_details& td = m_transfers[i];
      if (td.m_token_id != crypto::null_tid || is_spent(td, false) || td.m_frozen || td.m_key_image_partial || !is_transfer_unlocked(td) || td.m_tx.version <= txversion::v1)
        continue;

      if (td.amount() < base_fee.first)
        native_fee_dust_outputs.push_back(i);
      else
        native_fee_transfer_outputs.push_back(i);
    }

    return create_transactions_from(m_account_public_address, false, 1, native_fee_transfer_outputs, native_fee_dust_outputs, cryptonote::TX_OUTPUT_DECOYS, 0 /* unlock_time */, 1 /*priority */, std::vector<uint8_t>{}, requested_token_id, cryptonote::txtype::standard, std::move(unmixable_outputs));
  }

  // split in "dust" and "non dust" to make it easier to select outputs
  std::vector<size_t> unmixable_transfer_outputs, unmixable_dust_outputs;
  for (auto n: unmixable_outputs)
  {
    if (m_transfers[n].amount() < base_fee.first)
      unmixable_dust_outputs.push_back(n);
    else
      unmixable_transfer_outputs.push_back(n);
  }

  return create_transactions_from(m_account_public_address, false, 1, unmixable_transfer_outputs, unmixable_dust_outputs, 0 /*fake_outs_count */, 0 /* unlock_time */, 1 /*priority */, std::vector<uint8_t>{});
}
//----------------------------------------------------------------------------------------------------
void wallet2::discard_unmixable_outputs()
{
  // may throw
  std::vector<size_t> unmixable_outputs = select_available_unmixable_outputs();
  for (size_t idx : unmixable_outputs)
  {
    freeze(idx);
  }
}

bool wallet2::get_tx_key_cached(const crypto::hash &txid, crypto::secret_key &tx_key, std::vector<crypto::secret_key> &additional_tx_keys) const
{
  additional_tx_keys.clear();
  const std::unordered_map<crypto::hash, crypto::secret_key>::const_iterator i = m_tx_keys.find(txid);
  if (i == m_tx_keys.end())
    return false;
  tx_key = i->second;
  if (tx_key == crypto::null_skey)
    return false;
  const auto j = m_additional_tx_keys.find(txid);
  if (j != m_additional_tx_keys.end())
    additional_tx_keys = j->second;
  return true;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::get_tx_key(const crypto::hash &txid, crypto::secret_key &tx_key, std::vector<crypto::secret_key> &additional_tx_keys)
{
  bool r = get_tx_key_cached(txid, tx_key, additional_tx_keys);
  if (r)
  {
    MDEBUG("tx key cached for txid: " << txid);
    return true;
  }

  auto & hwdev = get_account().get_device();

  // So far only Cold protocol devices are supported.
  if (hwdev.device_protocol() != hw::device::protocol::COLD)
  {
    return false;
  }

  const auto tx_data_it = m_tx_device.find(txid);
  if (tx_data_it == m_tx_device.end())
  {
    MDEBUG("Aux data not found for txid: " << txid);
    return false;
  }

  auto dev_cold = dynamic_cast<::hw::device_cold*>(&hwdev);
  CHECK_AND_ASSERT_THROW_MES(dev_cold, "Device does not implement cold signing interface");
  if (!dev_cold->is_get_tx_key_supported())
  {
    MDEBUG("get_tx_key not supported by the device");
    return false;
  }

  hw::device_cold::tx_key_data_t tx_key_data;
  dev_cold->load_tx_key_data(tx_key_data, tx_data_it->second);

  // Load missing tx prefix hash
  if (tx_key_data.tx_prefix_hash.empty())
  {
    nlohmann::json get_transactions_params{
      {"txs_hashes", { tools::type_to_hex(txid) }},
      {"data", true},
      {"split", true}
    };
    auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);

    cryptonote::transaction tx;
    crypto::hash tx_hash{};
    std::string tx_data;
    crypto::hash tx_prefix_hash{};
    const auto& res_tx = res["txs"].front();
    std::string tx_blob_hex = res_tx["pruned"].get<std::string>();
    if (res_tx["prunable"])
      tx_blob_hex.append(res_tx["prunable"].get<std::string_view>());

    THROW_WALLET_EXCEPTION_IF(not oxenc::is_hex(tx_blob_hex), error::wallet_internal_error, "Failed to parse transaction from daemon");
    tx_data = oxenc::from_hex(tx_blob_hex);
    THROW_WALLET_EXCEPTION_IF(!cryptonote::parse_and_validate_tx_from_blob(tx_data, tx, tx_hash, tx_prefix_hash),
                              error::wallet_internal_error, "Failed to validate transaction from daemon");
    THROW_WALLET_EXCEPTION_IF(tx_hash != txid, error::wallet_internal_error,
                              "Failed to get the right transaction from daemon");

    tx_key_data.tx_prefix_hash = std::string(tx_prefix_hash.data, 32);
  }

  std::vector<crypto::secret_key> tx_keys;
  dev_cold->get_tx_key(tx_keys, tx_key_data, m_account.get_keys().m_view_secret_key);
  if (tx_keys.empty())
  {
    MDEBUG("Empty tx keys for txid: " << txid);
    return false;
  }

  if (tx_keys[0] == crypto::null_skey)
  {
    return false;
  }

  tx_key = tx_keys[0];
  tx_keys.erase(tx_keys.begin());
  additional_tx_keys = tx_keys;
  return true;
}
//----------------------------------------------------------------------------------------------------
void wallet2::set_tx_key(const crypto::hash &txid, const crypto::secret_key &tx_key, const std::vector<crypto::secret_key> &additional_tx_keys)
{
  // fetch tx from daemon and check if secret keys agree with corresponding public keys
  nlohmann::json get_transactions_params{
    {"txs_hashes", {tools::type_to_hex(txid)}},
    {"data",true}
  };
  auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);
  cryptonote::transaction tx;
  crypto::hash tx_hash;
  THROW_WALLET_EXCEPTION_IF(!get_pruned_tx(res["txs"].front(), tx, tx_hash), error::wallet_internal_error,
      "Failed to get transaction from daemon");
  THROW_WALLET_EXCEPTION_IF(tx_hash != txid, error::wallet_internal_error, "txid mismatch");
  std::vector<tx_extra_field> tx_extra_fields;
  THROW_WALLET_EXCEPTION_IF(!parse_tx_extra(tx.extra, tx_extra_fields), error::wallet_internal_error, "Transaction extra has unsupported format");
  tx_extra_pub_key pub_key_field;
  bool found = false;
  size_t index = 0;
  while (find_tx_extra_field_by_type(tx_extra_fields, pub_key_field, index++))
  {
    crypto::public_key calculated_pub_key;
    crypto::secret_key_to_public_key(tx_key, calculated_pub_key);
    if (calculated_pub_key == pub_key_field.pub_key)
    {
      found = true;
      break;
    }
  }
  THROW_WALLET_EXCEPTION_IF(!found, error::wallet_internal_error, "Given tx secret key doesn't agree with the tx public key in the blockchain");
  tx_extra_additional_pub_keys additional_tx_pub_keys;
  find_tx_extra_field_by_type(tx_extra_fields, additional_tx_pub_keys);
  THROW_WALLET_EXCEPTION_IF(additional_tx_keys.size() != additional_tx_pub_keys.data.size(), error::wallet_internal_error, "The number of additional tx secret keys doesn't agree with the number of additional tx public keys in the blockchain" );
  m_tx_keys.insert(std::make_pair(txid, tx_key));
  m_additional_tx_keys.insert(std::make_pair(txid, additional_tx_keys));
}

//----------------------------------------------------------------------------------------------------
namespace {
  // The parts of a ring-signed input that a spend proof signs over. Native BDX
  // inputs (txin_to_key) and privacy-token inputs (txin_zy_input) are both
  // covered: a proof that skipped token inputs would only show ownership of the
  // BDX inputs paying the fee. Token outputs live in the amount=0 output bucket
  // keyed by their stealth address, so their ring is fetched with amount 0.
  struct spend_proof_input
  {
    uint64_t amount;
    const std::vector<uint64_t>& key_offsets;
    const crypto::key_image& k_image;
  };

  std::optional<spend_proof_input> get_spend_proof_input(const cryptonote::txin_v& in)
  {
    if (const auto* in_key = std::get_if<cryptonote::txin_to_key>(&in))
      return spend_proof_input{in_key->amount, in_key->key_offsets, in_key->k_image};
    if (const auto* in_zy = std::get_if<cryptonote::txin_zy_input>(&in))
      return spend_proof_input{0, in_zy->key_offsets, in_zy->k_image};
    return std::nullopt;
  }
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::get_spend_proof(const crypto::hash &txid, std::string_view message)
{
  THROW_WALLET_EXCEPTION_IF(m_watch_only, error::wallet_internal_error,
    "get_spend_proof requires spend secret key and is not available for a watch-only wallet");

  // fetch tx from daemon
  nlohmann::json get_transactions_params{
    {"txs_hashes", {tools::type_to_hex(txid)}},
    {"data",true}
  };
  auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);

  cryptonote::transaction tx;
  crypto::hash tx_hash;
  THROW_WALLET_EXCEPTION_IF(!get_pruned_tx(res["txs"][0], tx, tx_hash), error::wallet_internal_error, "Failed to get tx from daemon");

  std::vector<std::vector<crypto::signature>> signatures;

  // get signature prefix hash
  std::string sig_prefix_data = tools::copy_guts(txid);
  sig_prefix_data += message;
  crypto::hash sig_prefix_hash;
  crypto::cn_fast_hash(sig_prefix_data.data(), sig_prefix_data.size(), sig_prefix_hash);

  for(size_t i = 0; i < tx.vin.size(); ++i)
  {
    const auto in_key = get_spend_proof_input(tx.vin[i]);
    if (!in_key)
      continue;

    // check if the key image belongs to us
    const auto found = m_key_images.find(in_key->k_image);
    if(found == m_key_images.end())
    {
      THROW_WALLET_EXCEPTION_IF(i > 0, error::wallet_internal_error, "subset of key images belong to us, very weird!");
      THROW_WALLET_EXCEPTION_IF(true, error::wallet_internal_error, "This tx wasn't generated by this wallet!");
    }

    // derive the real output keypair
    const transfer_details& in_td = m_transfers[found->second];
    const crypto::public_key* in_tx_out_pkey_ptr = nullptr;
    const auto& target = in_td.m_tx.vout[in_td.m_internal_output_index].target;
    if (const auto* tx_key = std::get_if<txout_to_key>(&target))
      in_tx_out_pkey_ptr = &tx_key->key;
    else if (const auto* zarc = std::get_if<cryptonote::tx_out_zyphora>(&target))
      in_tx_out_pkey_ptr = &zarc->stealth_address;
    THROW_WALLET_EXCEPTION_IF(!in_tx_out_pkey_ptr, error::wallet_internal_error, "Output is not txout_to_key or tx_out_zyphora");
    const crypto::public_key in_tx_pub_key = get_tx_pub_key_from_extra(in_td.m_tx, in_td.m_pk_index);
    const std::vector<crypto::public_key> in_additionakl_tx_pub_keys = get_additional_tx_pub_keys_from_extra(in_td.m_tx);
    keypair in_ephemeral;
    crypto::key_image in_img;
    THROW_WALLET_EXCEPTION_IF(!generate_key_image_helper(m_account.get_keys(), m_subaddresses, *in_tx_out_pkey_ptr, in_tx_pub_key, in_additionakl_tx_pub_keys, in_td.m_internal_output_index, in_ephemeral, in_img, m_account.get_device()),
      error::wallet_internal_error, "failed to generate key image");
    THROW_WALLET_EXCEPTION_IF(in_key->k_image != in_img, error::wallet_internal_error, "key image mismatch");

    // get output pubkeys in the ring
    const std::vector<uint64_t> absolute_offsets = cryptonote::relative_output_offsets_to_absolute(in_key->key_offsets);
    const size_t ring_size = in_key->key_offsets.size();
    THROW_WALLET_EXCEPTION_IF(absolute_offsets.size() != ring_size, error::wallet_internal_error, "absolute offsets size is wrong");
    rpc::GET_OUTPUTS_BIN::request req{};
    req.outputs.resize(ring_size);
    for (size_t j = 0; j < ring_size; ++j)
    {
      req.outputs[j].amount = in_key->amount;
      req.outputs[j].index = absolute_offsets[j];
    }
    rpc::GET_OUTPUTS_BIN::response res{};
    bool r = invoke_http<rpc::GET_OUTPUTS_BIN>(req, res);
    THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_outs.bin");
    THROW_WALLET_EXCEPTION_IF(res.status == rpc::STATUS_BUSY, error::daemon_busy, "get_outs.bin");
    THROW_WALLET_EXCEPTION_IF(res.status != rpc::STATUS_OK, error::wallet_internal_error, "get_outs.bin");
    THROW_WALLET_EXCEPTION_IF(res.outs.size() != ring_size, error::wallet_internal_error,
      "daemon returned wrong response for get_outs.bin, wrong amounts count = " +
      std::to_string(res.outs.size()) + ", expected " +  std::to_string(ring_size));

    // copy pubkey pointers
    std::vector<const crypto::public_key*> p_output_keys;
    p_output_keys.reserve(res.outs.size());
    for (auto& out : res.outs)
      p_output_keys.push_back(&out.key);

    // figure out real output index and secret key
    size_t sec_index = -1;
    for (size_t j = 0; j < ring_size; ++j)
    {
      if (res.outs[j].key == in_ephemeral.pub)
      {
        sec_index = j;
        break;
      }
    }
    THROW_WALLET_EXCEPTION_IF(sec_index >= ring_size, error::wallet_internal_error, "secret index not found");

    // generate ring sig for this input
    auto& sigs = signatures.emplace_back(in_key->key_offsets.size());
    crypto::generate_ring_signature(sig_prefix_hash, in_key->k_image, p_output_keys, in_ephemeral.sec, sec_index, sigs.data());
  }

  std::string sig_str{SPEND_PROOF_MAGIC};
  for (const std::vector<crypto::signature>& ring_sig : signatures)
    for (const crypto::signature& sig : ring_sig)
       sig_str += tools::base58::encode(tools::view_guts(sig));
  return sig_str;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::check_spend_proof(const crypto::hash &txid, std::string_view message, std::string_view sig_str)
{
  THROW_WALLET_EXCEPTION_IF(!tools::starts_with(sig_str, SPEND_PROOF_MAGIC),
      error::wallet_internal_error, "Signature header check error");
  sig_str.remove_prefix(SPEND_PROOF_MAGIC.size());

  // fetch tx from daemon
  nlohmann::json get_transactions_params{
    {"txs_hashes", {tools::type_to_hex(txid)}},
    {"data",true}
  };
  auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);

  cryptonote::transaction tx;
  crypto::hash tx_hash;
  THROW_WALLET_EXCEPTION_IF(!get_pruned_tx(res["txs"][0], tx, tx_hash), error::wallet_internal_error, "failed to get tx from daemon");

  // check signature size
  size_t num_sigs = 0;
  for(size_t i = 0; i < tx.vin.size(); ++i)
  {
    const auto in_key = get_spend_proof_input(tx.vin[i]);
    if (in_key)
      num_sigs += in_key->key_offsets.size();
  }
  std::vector<std::vector<crypto::signature>> signatures = { std::vector<crypto::signature>(1) };
  const size_t sig_len = tools::base58::encode(tools::view_guts(signatures[0][0])).size();
  if( sig_str.size() != num_sigs * sig_len ) {
    return false;
  }

  // decode base58
  signatures.clear();
  for(size_t i = 0; i < tx.vin.size(); ++i)
  {
    const auto in_key = get_spend_proof_input(tx.vin[i]);
    if (!in_key)
      continue;
    signatures.resize(signatures.size() + 1);
    signatures.back().resize(in_key->key_offsets.size());
    for (size_t j = 0; j < in_key->key_offsets.size(); ++j)
    {
      std::string sig_decoded;
      THROW_WALLET_EXCEPTION_IF(!tools::base58::decode(sig_str.substr(0, sig_len), sig_decoded), error::wallet_internal_error, "Signature decoding error");
      THROW_WALLET_EXCEPTION_IF(sizeof(crypto::signature) != sig_decoded.size(), error::wallet_internal_error, "Signature decoding error");
      memcpy(&signatures.back()[j], sig_decoded.data(), sizeof(crypto::signature));
      sig_str.remove_prefix(sig_len);
    }
  }

  // get signature prefix hash
  std::string sig_prefix_data = tools::copy_guts(txid);
  sig_prefix_data += message;
  crypto::hash sig_prefix_hash;
  crypto::cn_fast_hash(sig_prefix_data.data(), sig_prefix_data.size(), sig_prefix_hash);

  std::vector<std::vector<crypto::signature>>::const_iterator sig_iter = signatures.cbegin();
  for(size_t i = 0; i < tx.vin.size(); ++i)
  {
    const auto in_key = get_spend_proof_input(tx.vin[i]);
    if (!in_key)
      continue;

    // get output pubkeys in the ring
    rpc::GET_OUTPUTS_BIN::request req{};
    const std::vector<uint64_t> absolute_offsets = cryptonote::relative_output_offsets_to_absolute(in_key->key_offsets);
    req.outputs.resize(absolute_offsets.size());
    for (size_t j = 0; j < absolute_offsets.size(); ++j)
    {
      req.outputs[j].amount = in_key->amount;
      req.outputs[j].index = absolute_offsets[j];
    }
    rpc::GET_OUTPUTS_BIN::response res{};
    bool r = invoke_http<rpc::GET_OUTPUTS_BIN>(req, res);
    THROW_WALLET_EXCEPTION_IF(!r, error::no_connection_to_daemon, "get_outs.bin");
    THROW_WALLET_EXCEPTION_IF(res.status == rpc::STATUS_BUSY, error::daemon_busy, "get_outs.bin");
    THROW_WALLET_EXCEPTION_IF(res.status != rpc::STATUS_OK, error::wallet_internal_error, "get_outs.bin");
    THROW_WALLET_EXCEPTION_IF(res.outs.size() != req.outputs.size(), error::wallet_internal_error,
      "daemon returned wrong response for get_outs.bin, wrong amounts count = " +
      std::to_string(res.outs.size()) + ", expected " +  std::to_string(req.outputs.size()));

    // copy pointers
    std::vector<const crypto::public_key *> p_output_keys;
    for (const auto& out : res.outs)
      p_output_keys.push_back(&out.key);

    // check this ring
    if (!crypto::check_ring_signature(sig_prefix_hash, in_key->k_image, p_output_keys, sig_iter->data()))
      return false;
    ++sig_iter;
  }
  THROW_WALLET_EXCEPTION_IF(sig_iter != signatures.cend(), error::wallet_internal_error, "Signature iterator didn't reach the end");
  return true;
}
//----------------------------------------------------------------------------------------------------

void wallet2::check_tx_key(const crypto::hash &txid, const crypto::secret_key &tx_key, const std::vector<crypto::secret_key> &additional_tx_keys, const cryptonote::account_public_address &address, uint64_t &received, bool &in_pool, uint64_t &confirmations, std::map<crypto::token_id, uint64_t>& token_received)
{
  crypto::key_derivation derivation;
  THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(address.m_view_public_key, tx_key, derivation), error::wallet_internal_error,
    "Failed to generate key derivation from supplied parameters");

  std::vector<crypto::key_derivation> additional_derivations;
  additional_derivations.resize(additional_tx_keys.size());
  for (size_t i = 0; i < additional_tx_keys.size(); ++i)
    THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(address.m_view_public_key, additional_tx_keys[i], additional_derivations[i]), error::wallet_internal_error,
      "Failed to generate key derivation from supplied parameters");

  check_tx_key_helper(txid, derivation, additional_derivations, address, received, in_pool, confirmations, token_received);
}

void wallet2::check_tx_key_helper(const cryptonote::transaction &tx, const crypto::key_derivation &derivation, const std::vector<crypto::key_derivation> &additional_derivations, const cryptonote::account_public_address &address, uint64_t &received, std::map<crypto::token_id, uint64_t>& token_received) const
{
  received = 0;

  // HF22: tx_out_zyphora outputs are not present in the native rct
  // ecdhInfo/outPk arrays (they carry their own commitment). Those arrays are
  // compacted to native (txout_to_key) outputs, so index them by the
  // native-output position, not the vout position n. (mirrors expand_transaction_1)
  size_t rct_output_index = 0;
  for (size_t n = 0; n < tx.vout.size(); ++n)
  {
    const cryptonote::txout_to_key* const out_key = std::get_if<cryptonote::txout_to_key>(std::addressof(tx.vout[n].target));
    const cryptonote::tx_out_zyphora* const out_zyphora = std::get_if<cryptonote::tx_out_zyphora>(std::addressof(tx.vout[n].target));

    if (!out_key && !out_zyphora)
      continue;

    crypto::public_key target_stealth_address = out_key ? out_key->key : out_zyphora->stealth_address;

    crypto::public_key derived_out_key;
    bool r = crypto::derive_public_key(derivation, n, address.m_spend_public_key, derived_out_key);
    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to derive public key");
    bool found = target_stealth_address == derived_out_key;
    crypto::key_derivation found_derivation = derivation;
    if (!found && !additional_derivations.empty())
    {
      r = crypto::derive_public_key(additional_derivations[n], n, address.m_spend_public_key, derived_out_key);
      THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to derive public key");
      found = target_stealth_address == derived_out_key;
      found_derivation = additional_derivations[n];
    }

    if (found)
    {
      uint64_t amount;
      if (out_zyphora)
      {
        crypto::token_id token_id{};
        rct::key amount_mask{}, token_blinding_mask{};
        bool decoded = cryptonote::decode_zyphora_output(
                 m_account.get_keys(), *out_zyphora, found_derivation, n,
                 amount, token_id, amount_mask, token_blinding_mask);
        if (decoded)
          token_received[token_id] += amount;
      }
      else
      {
        if (tx.version == txversion::v1 || tx.rct_signatures.type == rct::RCTType::Null)
        {
          amount = tx.vout[n].amount;
        }
        else
        {
          crypto::secret_key scalar1;
          crypto::derivation_to_scalar(found_derivation, n, scalar1);
          rct::ecdhTuple ecdh_info = tx.rct_signatures.ecdhInfo[rct_output_index];
          rct::ecdhDecode(ecdh_info, rct::sk2rct(scalar1), tools::equals_any(tx.rct_signatures.type, rct::RCTType::Bulletproof2, rct::RCTType::CLSAG, rct::RCTType::BulletproofPlus));
          const rct::key C = tx.rct_signatures.outPk[rct_output_index].mask;
          rct::key Ctmp;
          THROW_WALLET_EXCEPTION_IF(sc_check(ecdh_info.mask.bytes) != 0, error::wallet_internal_error, "Bad ECDH input mask");
          THROW_WALLET_EXCEPTION_IF(sc_check(ecdh_info.amount.bytes) != 0, error::wallet_internal_error, "Bad ECDH input amount");
          rct::addKeys2(Ctmp, ecdh_info.mask, ecdh_info.amount, rct::H);
          if (rct::equalKeys(C, Ctmp))
            amount = rct::h2d(ecdh_info.amount);
          else
            amount = 0;
        }
        received += amount;
      }
    }
    if (out_key)
      ++rct_output_index;
  }
}

void wallet2::check_tx_key_helper(const crypto::hash &txid, const crypto::key_derivation &derivation, const std::vector<crypto::key_derivation> &additional_derivations, const cryptonote::account_public_address &address, uint64_t &received, bool &in_pool, uint64_t &confirmations, std::map<crypto::token_id, uint64_t>& token_received)
{
  nlohmann::json get_transactions_params{
    {"txs_hashes", { tools::type_to_hex(txid) }},
    {"data", true},
  };
  auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);
  cryptonote::transaction tx;
  crypto::hash tx_hash;
  bool ok = get_pruned_tx(res["txs"].front(), tx, tx_hash);
  THROW_WALLET_EXCEPTION_IF(!ok, error::wallet_internal_error, "Failed to parse transaction from daemon");
  THROW_WALLET_EXCEPTION_IF(tx_hash != txid, error::wallet_internal_error,
    "Failed to get the right transaction from daemon");
  THROW_WALLET_EXCEPTION_IF(!additional_derivations.empty() && additional_derivations.size() != tx.vout.size(), error::wallet_internal_error,
    "The size of additional derivations is wrong");

  check_tx_key_helper(tx, derivation, additional_derivations, address, received, token_received);

  in_pool = res["txs"].front().value("in_pool", false);
  confirmations = 0;
  if (!in_pool)
  {
    std::string err;
    uint64_t bc_height = get_daemon_blockchain_height(err);
    if (err.empty())
      confirmations = bc_height - res["txs"].front()["block_height"].get<uint64_t>();
  }
}

std::string wallet2::get_tx_proof(const crypto::hash &txid, const cryptonote::account_public_address &address, bool is_subaddress, std::string_view message)
{
    // fetch tx pubkey from the daemon
    nlohmann::json get_transactions_params{
      {"txs_hashes", {tools::type_to_hex(txid)}},
      {"data", true},
    };
    auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);

    cryptonote::transaction tx;
    crypto::hash tx_hash;
    bool ok = get_pruned_tx(res["txs"].front(), tx, tx_hash);
    THROW_WALLET_EXCEPTION_IF(!ok, error::wallet_internal_error, "Failed to parse transaction from daemon");
    THROW_WALLET_EXCEPTION_IF(tx_hash != txid, error::wallet_internal_error, "Failed to get the right transaction from daemon");

    // determine if the address is found in the subaddress hash table (i.e. whether the proof is outbound or inbound)
    crypto::secret_key tx_key = crypto::null_skey;
    std::vector<crypto::secret_key> additional_tx_keys;
    const bool is_out = m_subaddresses.count(address.m_spend_public_key) == 0;
    if (is_out)
    {
      THROW_WALLET_EXCEPTION_IF(!get_tx_key(txid, tx_key, additional_tx_keys), error::wallet_internal_error, "Tx secret key wasn't found in the wallet file.");
    }

    return get_tx_proof(tx, tx_key, additional_tx_keys, address, is_subaddress, message);
}

std::string wallet2::get_tx_proof(const cryptonote::transaction &tx, const crypto::secret_key &tx_key, const std::vector<crypto::secret_key> &additional_tx_keys, const cryptonote::account_public_address &address, bool is_subaddress, std::string_view message) const
{
  hw::device &hwdev = m_account.get_device();
  rct::key  aP;
  // determine if the address is found in the subaddress hash table (i.e. whether the proof is outbound or inbound)
  const bool is_out = m_subaddresses.count(address.m_spend_public_key) == 0;

  const crypto::hash txid = cryptonote::get_transaction_hash(tx);
  std::string prefix_data = tools::copy_guts(txid);
  prefix_data += message;
  crypto::hash prefix_hash;
  crypto::cn_fast_hash(prefix_data.data(), prefix_data.size(), prefix_hash);

  std::vector<crypto::public_key> shared_secret;
  std::vector<crypto::signature> sig;
  std::string sig_str;
  if (is_out)
  {
    const size_t num_sigs = 1 + additional_tx_keys.size();
    shared_secret.resize(num_sigs);
    sig.resize(num_sigs);

    hwdev.scalarmultKey(aP, rct::pk2rct(address.m_view_public_key), rct::sk2rct(tx_key));
    shared_secret[0] = rct::rct2pk(aP);
    crypto::public_key tx_pub_key;
    if (is_subaddress)
    {
      hwdev.scalarmultKey(aP, rct::pk2rct(address.m_spend_public_key), rct::sk2rct(tx_key));
      tx_pub_key = rct2pk(aP);
      hwdev.generate_tx_proof(prefix_hash, tx_pub_key, address.m_view_public_key, address.m_spend_public_key, shared_secret[0], tx_key, sig[0]);
    }
    else
    {
      hwdev.secret_key_to_public_key(tx_key, tx_pub_key);
      hwdev.generate_tx_proof(prefix_hash, tx_pub_key, address.m_view_public_key, std::nullopt, shared_secret[0], tx_key, sig[0]);
    }
    for (size_t i = 1; i < num_sigs; ++i)
    {
      hwdev.scalarmultKey(aP, rct::pk2rct(address.m_view_public_key), rct::sk2rct(additional_tx_keys[i - 1]));
      shared_secret[i] = rct::rct2pk(aP);
      if (is_subaddress)
      {
        hwdev.scalarmultKey(aP, rct::pk2rct(address.m_spend_public_key), rct::sk2rct(additional_tx_keys[i - 1]));
        tx_pub_key = rct2pk(aP);
        hwdev.generate_tx_proof(prefix_hash, tx_pub_key, address.m_view_public_key, address.m_spend_public_key, shared_secret[i], additional_tx_keys[i - 1], sig[i]);
      }
      else
      {
        hwdev.secret_key_to_public_key(additional_tx_keys[i - 1], tx_pub_key);
        hwdev.generate_tx_proof(prefix_hash, tx_pub_key, address.m_view_public_key, std::nullopt, shared_secret[i], additional_tx_keys[i - 1], sig[i]);
      }
    }
    sig_str = OUTBOUND_PROOF_MAGIC;
  }
  else
  {
    crypto::public_key tx_pub_key = get_tx_pub_key_from_extra(tx);
    THROW_WALLET_EXCEPTION_IF(tx_pub_key == null_pkey, error::wallet_internal_error, "Tx pubkey was not found");

    std::vector<crypto::public_key> additional_tx_pub_keys = get_additional_tx_pub_keys_from_extra(tx);
    const size_t num_sigs = 1 + additional_tx_pub_keys.size();
    shared_secret.resize(num_sigs);
    sig.resize(num_sigs);

    const crypto::secret_key& a = m_account.get_keys().m_view_secret_key;
    hwdev.scalarmultKey(aP, rct::pk2rct(tx_pub_key), rct::sk2rct(a));
    shared_secret[0] =  rct2pk(aP);
    if (is_subaddress)
    {
      hwdev.generate_tx_proof(prefix_hash, address.m_view_public_key, tx_pub_key, address.m_spend_public_key, shared_secret[0], a, sig[0]);
    }
    else
    {
      hwdev.generate_tx_proof(prefix_hash, address.m_view_public_key, tx_pub_key, std::nullopt, shared_secret[0], a, sig[0]);
    }
    for (size_t i = 1; i < num_sigs; ++i)
    {
      hwdev.scalarmultKey(aP,rct::pk2rct(additional_tx_pub_keys[i - 1]), rct::sk2rct(a));
      shared_secret[i] = rct2pk(aP);
      if (is_subaddress)
      {
        hwdev.generate_tx_proof(prefix_hash, address.m_view_public_key, additional_tx_pub_keys[i - 1], address.m_spend_public_key, shared_secret[i], a, sig[i]);
      }
      else
      {
        hwdev.generate_tx_proof(prefix_hash, address.m_view_public_key, additional_tx_pub_keys[i - 1], std::nullopt, shared_secret[i], a, sig[i]);
      }
    }
    sig_str = INBOUND_PROOF_MAGIC;
  }
  const size_t num_sigs = shared_secret.size();

  // check if this address actually received any funds
  crypto::key_derivation derivation;
  THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(shared_secret[0], rct::rct2sk(rct::I), derivation), error::wallet_internal_error, "Failed to generate key derivation");
  std::vector<crypto::key_derivation> additional_derivations(num_sigs - 1);
  for (size_t i = 1; i < num_sigs; ++i)
    THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(shared_secret[i], rct::rct2sk(rct::I), additional_derivations[i - 1]), error::wallet_internal_error, "Failed to generate key derivation");
  uint64_t received;
  std::map<crypto::token_id, uint64_t> token_received;
  check_tx_key_helper(tx, derivation, additional_derivations, address, received, token_received);
  THROW_WALLET_EXCEPTION_IF(!received && token_received.empty(), error::wallet_internal_error, tr("No funds received in this tx."));

  // concatenate all signature strings
  for (size_t i = 0; i < num_sigs; ++i)
  {
    sig_str += tools::base58::encode(tools::view_guts(shared_secret[i]));
    sig_str += tools::base58::encode(tools::view_guts(sig[i]));
  }
  return sig_str;
}

bool wallet2::check_tx_proof(const crypto::hash &txid, const cryptonote::account_public_address &address, bool is_subaddress, std::string_view message, std::string_view sig_str, uint64_t &received, bool &in_pool, uint64_t &confirmations, std::map<crypto::token_id, uint64_t>& token_received)
{
  // fetch tx pubkey from the daemon
  nlohmann::json get_transactions_params{
    {"txs_hashes", {tools::type_to_hex(txid)}},
    {"data",true}
  };
  auto res = m_http_client.json_rpc("get_transactions", get_transactions_params);

  cryptonote::transaction tx;
  crypto::hash tx_hash;
  bool ok = get_pruned_tx(res["txs"].front(), tx, tx_hash);
  THROW_WALLET_EXCEPTION_IF(!ok, error::wallet_internal_error, "Failed to parse transaction from daemon");
  THROW_WALLET_EXCEPTION_IF(tx_hash != txid, error::wallet_internal_error, "Failed to get the right transaction from daemon");

  if (!check_tx_proof(tx, address, is_subaddress, message, sig_str, received, token_received))
    return false;

  in_pool = res["txs"].front().value("in_pool", false);;
  confirmations = 0;
  if (!in_pool)
  {
    std::string err;
    uint64_t bc_height = get_daemon_blockchain_height(err);
    if (err.empty())
      confirmations = bc_height - res["txs"].front()["block_height"].get<uint64_t>();
  }

  return true;
}

bool wallet2::check_tx_proof(const cryptonote::transaction &tx, const cryptonote::account_public_address &address, bool is_subaddress, std::string_view message, std::string_view sig_str, uint64_t &received, std::map<crypto::token_id, uint64_t>& token_received) const
{
  bool is_out;
  if (tools::starts_with(sig_str, OUTBOUND_PROOF_MAGIC)) {
    is_out = true;
    sig_str.remove_prefix(OUTBOUND_PROOF_MAGIC.size());
  } else if (tools::starts_with(sig_str, INBOUND_PROOF_MAGIC)) {
    is_out = false;
    sig_str.remove_prefix(INBOUND_PROOF_MAGIC.size());
  } else {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "Signature header check error");
  }

  // decode base58
  std::vector<crypto::public_key> shared_secret(1);
  std::vector<crypto::signature> sig(1);
  const size_t pk_len = tools::base58::encode(tools::view_guts(shared_secret[0])).size();
  const size_t sig_len = tools::base58::encode(tools::view_guts(sig[0])).size();
  const size_t num_sigs = sig_str.size() / (pk_len + sig_len);
  THROW_WALLET_EXCEPTION_IF(sig_str.size() % (pk_len + sig_len), error::wallet_internal_error,
    "Wrong signature size");
  shared_secret.resize(num_sigs);
  sig.resize(num_sigs);
  std::string pk_decoded, sig_decoded;
  for (size_t i = 0; i < num_sigs; ++i)
  {
    pk_decoded.clear();
    sig_decoded.clear();
    THROW_WALLET_EXCEPTION_IF(!tools::base58::decode(sig_str.substr(0, pk_len), pk_decoded), error::wallet_internal_error,
      "Signature decoding error");
    sig_str.remove_prefix(pk_len);
    THROW_WALLET_EXCEPTION_IF(!tools::base58::decode(sig_str.substr(0, sig_len), sig_decoded), error::wallet_internal_error,
      "Signature decoding error");
    sig_str.remove_prefix(sig_len);
    THROW_WALLET_EXCEPTION_IF(sizeof(crypto::public_key) != pk_decoded.size() || sizeof(crypto::signature) != sig_decoded.size(), error::wallet_internal_error,
      "Signature decoding error");
    memcpy(&shared_secret[i], pk_decoded.data(), sizeof(crypto::public_key));
    memcpy(&sig[i], sig_decoded.data(), sizeof(crypto::signature));
  }

  crypto::public_key tx_pub_key = get_tx_pub_key_from_extra(tx);
  THROW_WALLET_EXCEPTION_IF(tx_pub_key == null_pkey, error::wallet_internal_error, "Tx pubkey was not found");

  std::vector<crypto::public_key> additional_tx_pub_keys = get_additional_tx_pub_keys_from_extra(tx);
  THROW_WALLET_EXCEPTION_IF(additional_tx_pub_keys.size() + 1 != num_sigs, error::wallet_internal_error, "Signature size mismatch with additional tx pubkeys");

  const crypto::hash txid = cryptonote::get_transaction_hash(tx);
  std::string prefix_data = tools::copy_guts(txid);
  prefix_data += message;
  crypto::hash prefix_hash;
  crypto::cn_fast_hash(prefix_data.data(), prefix_data.size(), prefix_hash);

  // check signature
  std::vector<int> good_signature(num_sigs, 0);
  if (is_out)
  {
    good_signature[0] = is_subaddress ?
      crypto::check_tx_proof(prefix_hash, tx_pub_key, address.m_view_public_key, address.m_spend_public_key, shared_secret[0], sig[0]) :
      crypto::check_tx_proof(prefix_hash, tx_pub_key, address.m_view_public_key, std::nullopt, shared_secret[0], sig[0]);

    for (size_t i = 0; i < additional_tx_pub_keys.size(); ++i)
    {
      good_signature[i + 1] = is_subaddress ?
        crypto::check_tx_proof(prefix_hash, additional_tx_pub_keys[i], address.m_view_public_key, address.m_spend_public_key, shared_secret[i + 1], sig[i + 1]) :
        crypto::check_tx_proof(prefix_hash, additional_tx_pub_keys[i], address.m_view_public_key, std::nullopt, shared_secret[i + 1], sig[i + 1]);
    }
  }
  else
  {
    good_signature[0] = is_subaddress ?
      crypto::check_tx_proof(prefix_hash, address.m_view_public_key, tx_pub_key, address.m_spend_public_key, shared_secret[0], sig[0]) :
      crypto::check_tx_proof(prefix_hash, address.m_view_public_key, tx_pub_key, std::nullopt, shared_secret[0], sig[0]);

    for (size_t i = 0; i < additional_tx_pub_keys.size(); ++i)
    {
      good_signature[i + 1] = is_subaddress ?
        crypto::check_tx_proof(prefix_hash, address.m_view_public_key, additional_tx_pub_keys[i], address.m_spend_public_key, shared_secret[i + 1], sig[i + 1]) :
        crypto::check_tx_proof(prefix_hash, address.m_view_public_key, additional_tx_pub_keys[i], std::nullopt, shared_secret[i + 1], sig[i + 1]);
    }
  }

  if (std::any_of(good_signature.begin(), good_signature.end(), [](int i) { return i > 0; }))
  {
    // obtain key derivation by multiplying scalar 1 to the shared secret
    crypto::key_derivation derivation;
    if (good_signature[0])
      THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(shared_secret[0], rct::rct2sk(rct::I), derivation), error::wallet_internal_error, "Failed to generate key derivation");

    std::vector<crypto::key_derivation> additional_derivations(num_sigs - 1);
    for (size_t i = 1; i < num_sigs; ++i)
      if (good_signature[i])
        THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(shared_secret[i], rct::rct2sk(rct::I), additional_derivations[i - 1]), error::wallet_internal_error, "Failed to generate key derivation");

    check_tx_key_helper(tx, derivation, additional_derivations, address, received, token_received);
    return true;
  }
  return false;
}

std::string wallet2::get_reserve_proof(const std::optional<std::pair<uint32_t, uint64_t>> &account_minreserve, std::string prefix_data)
{
  THROW_WALLET_EXCEPTION_IF(m_watch_only || m_multisig, error::wallet_internal_error, "Reserve proof can only be generated by a full wallet");
  THROW_WALLET_EXCEPTION_IF(balance_all(true) == 0, error::wallet_internal_error, "Zero balance");
  THROW_WALLET_EXCEPTION_IF(account_minreserve && balance(account_minreserve->first, true) < account_minreserve->second, error::wallet_internal_error,
    "Not enough balance in this account for the requested minimum reserve amount");

  // determine which outputs to include in the proof
  std::vector<size_t> selected_transfers;
  for (size_t i = 0; i < m_transfers.size(); ++i)
  {
    const transfer_details &td = m_transfers[i];
    if (!is_spent(td, true) && !td.m_frozen && (!account_minreserve || (account_minreserve->first == td.m_subaddr_index.major && td.m_token_id == crypto::null_tid)))
      selected_transfers.push_back(i);
  }

  if (account_minreserve)
  {
    THROW_WALLET_EXCEPTION_IF(account_minreserve->second == 0, error::wallet_internal_error, "Proved amount must be greater than 0");
    // minimize the number of outputs included in the proof, by only picking the N largest outputs that can cover the requested min reserve amount
    std::sort(selected_transfers.begin(), selected_transfers.end(), [&](const size_t a, const size_t b)
      { return m_transfers[a].amount() > m_transfers[b].amount(); });
    while (selected_transfers.size() >= 2 && m_transfers[selected_transfers[1]].amount() >= account_minreserve->second)
      selected_transfers.erase(selected_transfers.begin());
    size_t sz = 0;
    uint64_t total = 0;
    while (total < account_minreserve->second)
    {
      total += m_transfers[selected_transfers[sz]].amount();
      ++sz;
    }
    selected_transfers.resize(sz);
  }

  // compute signature prefix hash
  prefix_data += tools::view_guts(m_account.get_keys().m_account_address);
  for (size_t i = 0; i < selected_transfers.size(); ++i)
  {
    prefix_data += tools::view_guts(m_transfers[selected_transfers[i]].m_key_image);
  }
  crypto::hash prefix_hash;
  crypto::cn_fast_hash(prefix_data.data(), prefix_data.size(), prefix_hash);

  // generate proof entries
  std::vector<reserve_proof_entry> proofs(selected_transfers.size());
  std::unordered_set<cryptonote::subaddress_index> subaddr_indices = { {0,0} };
  for (size_t i = 0; i < selected_transfers.size(); ++i)
  {
    const transfer_details &td = m_transfers[selected_transfers[i]];
    reserve_proof_entry& proof = proofs[i];
    proof.txid = td.m_txid;
    proof.index_in_tx = td.m_internal_output_index;
    proof.key_image = td.m_key_image;
    subaddr_indices.insert(td.m_subaddr_index);

    // get tx pub key
    const crypto::public_key tx_pub_key = get_tx_pub_key_from_extra(td.m_tx, td.m_pk_index);
    THROW_WALLET_EXCEPTION_IF(tx_pub_key == crypto::null_pkey, error::wallet_internal_error, "The tx public key isn't found");
    const std::vector<crypto::public_key> additional_tx_pub_keys = get_additional_tx_pub_keys_from_extra(td.m_tx);

    // determine which tx pub key was used for deriving the output key
    const crypto::public_key *tx_pub_key_used = &tx_pub_key;
    for (int i = 0; i < 2; ++i)
    {
      proof.shared_secret = rct::rct2pk(rct::scalarmultKey(rct::pk2rct(*tx_pub_key_used), rct::sk2rct(m_account.get_keys().m_view_secret_key)));
      crypto::key_derivation derivation;
      THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(proof.shared_secret, rct::rct2sk(rct::I), derivation),
        error::wallet_internal_error, "Failed to generate key derivation");
      crypto::public_key subaddress_spendkey;
      THROW_WALLET_EXCEPTION_IF(!derive_subaddress_public_key(td.get_public_key(), derivation, proof.index_in_tx, subaddress_spendkey),
        error::wallet_internal_error, "Failed to derive subaddress public key");
      if (m_subaddresses.count(subaddress_spendkey) == 1)
        break;
      THROW_WALLET_EXCEPTION_IF(additional_tx_pub_keys.empty(), error::wallet_internal_error,
        "Normal tx pub key doesn't derive the expected output, while the additional tx pub keys are empty");
      THROW_WALLET_EXCEPTION_IF(i == 1, error::wallet_internal_error,
        "Neither normal tx pub key nor additional tx pub key derive the expected output key");
      tx_pub_key_used = &additional_tx_pub_keys[proof.index_in_tx];
    }

    // generate signature for shared secret
    crypto::generate_tx_proof(prefix_hash, m_account.get_keys().m_account_address.m_view_public_key, *tx_pub_key_used, std::nullopt, proof.shared_secret, m_account.get_keys().m_view_secret_key, proof.shared_secret_sig);

    // derive ephemeral secret key
    crypto::key_image ki;
    cryptonote::keypair ephemeral;
    const bool r = cryptonote::generate_key_image_helper(m_account.get_keys(), m_subaddresses, td.get_public_key(), tx_pub_key,  additional_tx_pub_keys, td.m_internal_output_index, ephemeral, ki, m_account.get_device());
    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key image");
    THROW_WALLET_EXCEPTION_IF(ephemeral.pub != td.get_public_key(), error::wallet_internal_error, "Derived public key doesn't agree with the stored one");

    // generate signature for key image
    crypto::generate_key_image_signature(td.m_key_image, ephemeral.pub, ephemeral.sec, proof.key_image_sig);
  }

  // collect all subaddress spend keys that received those outputs and generate their signatures
  std::unordered_map<crypto::public_key, crypto::signature> subaddr_spendkeys;
  for (const cryptonote::subaddress_index &index : subaddr_indices)
  {
    crypto::secret_key subaddr_spend_skey = m_account.get_keys().m_spend_secret_key;
    if (!index.is_zero())
    {
      crypto::secret_key m = m_account.get_device().get_subaddress_secret_key(m_account.get_keys().m_view_secret_key, index);
      crypto::secret_key tmp = subaddr_spend_skey;
      sc_add((unsigned char*)&subaddr_spend_skey, (unsigned char*)&m, (unsigned char*)&tmp);
    }
    crypto::public_key subaddr_spend_pkey;
    secret_key_to_public_key(subaddr_spend_skey, subaddr_spend_pkey);
    crypto::generate_signature(prefix_hash, subaddr_spend_pkey, subaddr_spend_skey, subaddr_spendkeys[subaddr_spend_pkey]);
  }

  // serialize & encode
  std::ostringstream oss;
  boost::archive::portable_binary_oarchive ar(oss);
  ar << proofs << subaddr_spendkeys;
  std::string result{RESERVE_PROOF_MAGIC};
  result += tools::base58::encode(oss.str());
  return result;
}

bool wallet2::check_reserve_proof(const cryptonote::account_public_address &address, std::string_view message, std::string_view sig_str, uint64_t &total, uint64_t &spent, std::map<crypto::token_id, std::pair<uint64_t, uint64_t>> &token_totals)
{
  token_totals.clear();
  rpc::version_t rpc_version;
  THROW_WALLET_EXCEPTION_IF(!check_connection(&rpc_version), error::wallet_internal_error, "Failed to connect to daemon: " + get_daemon_address());
  THROW_WALLET_EXCEPTION_IF((rpc_version < rpc::version_t{1, 0}), error::wallet_internal_error, "Daemon RPC version is too old");

  THROW_WALLET_EXCEPTION_IF(!tools::starts_with(sig_str, RESERVE_PROOF_MAGIC), error::wallet_internal_error,
    "Signature header check error");
  sig_str.remove_prefix(RESERVE_PROOF_MAGIC.size());

  std::string sig_decoded;
  THROW_WALLET_EXCEPTION_IF(!tools::base58::decode(sig_str, sig_decoded), error::wallet_internal_error,
    "Signature decoding error");

  std::istringstream iss(sig_decoded);
  boost::archive::portable_binary_iarchive ar(iss);
  std::vector<reserve_proof_entry> proofs;
  std::unordered_map<crypto::public_key, crypto::signature> subaddr_spendkeys;
  ar >> proofs >> subaddr_spendkeys;

  THROW_WALLET_EXCEPTION_IF(subaddr_spendkeys.count(address.m_spend_public_key) == 0, error::wallet_internal_error,
    "The given address isn't found in the proof");

  std::vector<std::string> txids_hex;
  txids_hex.reserve(proofs.size());

  // compute signature prefix hash
  std::string prefix_data;
  prefix_data.reserve(message.size() + sizeof(cryptonote::account_public_address) + proofs.size() * sizeof(crypto::key_image));
  prefix_data.append(message);

  prefix_data += tools::view_guts(address);
  for (const auto& proof : proofs)
  {
    prefix_data += tools::view_guts(proof.key_image);
    txids_hex.push_back(tools::type_to_hex(proof.txid));
  }
  crypto::hash prefix_hash;
  crypto::cn_fast_hash(prefix_data.data(), prefix_data.size(), prefix_hash);

  // fetch txes from daemon
  nlohmann::json get_transactions_params{
    {"txs_hashes", std::move(txids_hex)},
    {"data",true}
  };
  auto gettx_res = m_http_client.json_rpc("get_transactions", get_transactions_params);

  // check spent status
  std::vector<std::string> key_images;
  key_images.reserve(proofs.size());
  for (size_t i = 0; i < proofs.size(); ++i)
    key_images.push_back(tools::type_to_hex(proofs[i].key_image));
  nlohmann::json req_params{
    {"key_images", key_images}
  };
  auto kispent_res = m_http_client.json_rpc("is_key_image_spent", req_params);
  THROW_WALLET_EXCEPTION_IF(kispent_res["spent_status"].size() != proofs.size(),
    error::wallet_internal_error, "Failed to get key image spent status from daemon");

  total = spent = 0;
  for (size_t i = 0; i < proofs.size(); ++i)
  {
    const reserve_proof_entry& proof = proofs[i];
    THROW_WALLET_EXCEPTION_IF(gettx_res["txs"][i].value("in_pool", false), error::wallet_internal_error, "Tx is unconfirmed");

    cryptonote::transaction tx;
    crypto::hash tx_hash;
    bool ok = get_pruned_tx(gettx_res["txs"][i], tx, tx_hash);
    THROW_WALLET_EXCEPTION_IF(!ok, error::wallet_internal_error, "Failed to parse transaction from daemon");

    THROW_WALLET_EXCEPTION_IF(tx_hash != proof.txid, error::wallet_internal_error, "Failed to get the right transaction from daemon");

    THROW_WALLET_EXCEPTION_IF(proof.index_in_tx >= tx.vout.size(), error::wallet_internal_error, "index_in_tx is out of bound");

    crypto::public_key out_key_pub = crypto::null_pkey;
    if (const cryptonote::txout_to_key* ok = std::get_if<cryptonote::txout_to_key>(&tx.vout[proof.index_in_tx].target))
      out_key_pub = ok->key;
    else if (const cryptonote::tx_out_zyphora* zy = std::get_if<cryptonote::tx_out_zyphora>(&tx.vout[proof.index_in_tx].target))
      out_key_pub = zy->stealth_address;
    
    THROW_WALLET_EXCEPTION_IF(out_key_pub == crypto::null_pkey, error::wallet_internal_error, "Output key wasn't found");

    // TODO(beldex): We should make a catch-all function that gets all the public
    // keys out into an array and iterate through all insteaad of multiple code
    // paths for additional keys and the main public key storage which can then
    // have multiple keys ..

    // But for now, the minimal fix to avoid re-architecting everything prematurely.

    // check singature for shared secret
    const bool is_miner = tx.vin.size() == 1 && std::holds_alternative<cryptonote::txin_gen>(tx.vin[0]);
    if (is_miner)
    {
      // NOTE(beldex): The master node reward is added as a duplicate TX public
      // key instead of into the additional public key, so we need to check upto
      // 2 public keys when we're checking miner transactions.

      // TODO(beldex): This might still be broken for governance rewards since it uses a deterministic key iirc.
      crypto::public_key main_keys[2] = {
          get_tx_pub_key_from_extra(tx, 0),
          get_tx_pub_key_from_extra(tx, 1),
      };

      for (crypto::public_key const &tx_pub_key : main_keys)
      {
        ok = crypto::check_tx_proof(prefix_hash, address.m_view_public_key, tx_pub_key, std::nullopt, proof.shared_secret, proof.shared_secret_sig);
        if (ok) break;
      }
    }
    else
    {
      const crypto::public_key tx_pub_key = get_tx_pub_key_from_extra(tx);
      THROW_WALLET_EXCEPTION_IF(tx_pub_key == crypto::null_pkey, error::wallet_internal_error, "The tx public key isn't found");
      ok = crypto::check_tx_proof(prefix_hash, address.m_view_public_key, tx_pub_key, std::nullopt, proof.shared_secret, proof.shared_secret_sig);
    }

    if (!ok)
    {
      const std::vector<crypto::public_key> additional_tx_pub_keys = get_additional_tx_pub_keys_from_extra(tx);
      if (additional_tx_pub_keys.size() == tx.vout.size())
        ok = crypto::check_tx_proof(prefix_hash, address.m_view_public_key, additional_tx_pub_keys[proof.index_in_tx], std::nullopt, proof.shared_secret, proof.shared_secret_sig);
    }

    if (!ok)
      return false;

    // check signature for key image
    ok = crypto::check_key_image_signature(proof.key_image, out_key_pub, proof.key_image_sig);
    if (!ok)
      return false;

    // check if the address really received the fund
    crypto::key_derivation derivation;
    THROW_WALLET_EXCEPTION_IF(!crypto::generate_key_derivation(proof.shared_secret, rct::rct2sk(rct::I), derivation), error::wallet_internal_error, "Failed to generate key derivation");
    crypto::public_key subaddr_spendkey;
    crypto::derive_subaddress_public_key(out_key_pub, derivation, proof.index_in_tx, subaddr_spendkey);
    THROW_WALLET_EXCEPTION_IF(subaddr_spendkeys.count(subaddr_spendkey) == 0, error::wallet_internal_error,
      "The address doesn't seem to have received the fund");

    // check amount
    uint64_t amount = tx.vout[proof.index_in_tx].amount;
    crypto::token_id token_id = crypto::null_tid;
    if (amount == 0 && std::holds_alternative<cryptonote::txout_to_key>(tx.vout[proof.index_in_tx].target))
    {
      // decode rct
      crypto::secret_key shared_secret;
      crypto::derivation_to_scalar(derivation, proof.index_in_tx, shared_secret);
      // HF22: native rct ecdhInfo is compacted to non-zyphora outputs; index
      // it by the native-output position, not the vout index.
      size_t rct_index = 0;
      for (size_t k = 0; k < proof.index_in_tx; ++k)
        if (!std::holds_alternative<cryptonote::tx_out_zyphora>(tx.vout[k].target))
          ++rct_index;
      THROW_WALLET_EXCEPTION_IF(rct_index >= tx.rct_signatures.ecdhInfo.size() || rct_index >= tx.rct_signatures.outPk.size(),
        error::wallet_internal_error, "rct index is out of bound");
      rct::ecdhTuple ecdh_info = tx.rct_signatures.ecdhInfo[rct_index];
      rct::ecdhDecode(ecdh_info, rct::sk2rct(shared_secret), tools::equals_any(tx.rct_signatures.type, rct::RCTType::Bulletproof2, rct::RCTType::CLSAG, rct::RCTType::BulletproofPlus));
      // The decrypted ecdh hint is written by the tx author, who is also the
      // prover here; only recomputing the on-chain commitment authenticates it.
      const rct::key C = tx.rct_signatures.outPk[rct_index].mask;
      rct::key Ctmp;
      THROW_WALLET_EXCEPTION_IF(sc_check(ecdh_info.mask.bytes) != 0, error::wallet_internal_error, "Bad ECDH input mask");
      THROW_WALLET_EXCEPTION_IF(sc_check(ecdh_info.amount.bytes) != 0, error::wallet_internal_error, "Bad ECDH input amount");
      rct::addKeys2(Ctmp, ecdh_info.mask, ecdh_info.amount, rct::H);
      THROW_WALLET_EXCEPTION_IF(!rct::equalKeys(C, Ctmp), error::wallet_internal_error,
        "Decoded amount does not match the output commitment; the reserve proof is misleading");
      amount = rct::h2d(ecdh_info.amount);
    }
    else if (std::holds_alternative<cryptonote::tx_out_zyphora>(tx.vout[proof.index_in_tx].target))
    {
      const auto& zout = std::get<cryptonote::tx_out_zyphora>(tx.vout[proof.index_in_tx].target);
      // The encrypted amount is written by the tx author, who is also the
      // prover here; decode_zyphora_output recomputes C = amount*T + mask*G
      // against the on-chain commitment, the only step that authenticates it.
      rct::key amount_mask{}, token_blinding_mask{};
      THROW_WALLET_EXCEPTION_IF(!cryptonote::decode_zyphora_output(m_account.get_keys(), zout, derivation,
          proof.index_in_tx, amount, token_id, amount_mask, token_blinding_mask),
        error::wallet_internal_error,
        "Decoded token amount does not match the output commitment; the reserve proof is misleading");
    }
    
    if (token_id == crypto::null_tid)
    {
      total += amount;
      if (kispent_res["spent_status"][i] != rpc::IS_KEY_IMAGE_SPENT::SPENT::UNSPENT)
        spent += amount;
    }
    else
    {
      token_totals[token_id].first += amount;
      if (kispent_res["spent_status"][i] != rpc::IS_KEY_IMAGE_SPENT::SPENT::UNSPENT)
        token_totals[token_id].second += amount;
    }
  }

  // check signatures for all subaddress spend keys
  for (const auto &i : subaddr_spendkeys)
  {
    if (!crypto::check_signature(prefix_hash, i.first, i.second))
      return false;
  }
  return true;
}

const fs::path& wallet2::get_wallet_file() const
{
  return m_wallet_file;
}

const fs::path& wallet2::get_keys_file() const
{
  return m_keys_file;
}

std::string wallet2::get_daemon_address() const
{
  return m_http_client.get_base_url();
}

uint64_t wallet2::get_daemon_blockchain_height(std::string& err) const
{
  uint64_t height;

  if (!m_node_rpc_proxy.get_height(height))
  {
    err = "daemon error";
    return 0;
  }

  err.clear();
  return height;
}

uint64_t wallet2::get_daemon_blockchain_target_height(std::string& err)
{
  uint64_t target_height = 0;
  if (!m_node_rpc_proxy.get_target_height(target_height))
  {
    err = "daemon error";
    return 0;
  }
  err.clear();
  return target_height;
}

uint64_t wallet2::get_approximate_blockchain_height() const
{
  const auto &netconf = cryptonote::get_config(m_nettype);
  const time_t since_ts = time(nullptr) - netconf.HEIGHT_ESTIMATE_TIMESTAMP;
  uint64_t approx_blockchain_height = netconf.HEIGHT_ESTIMATE_HEIGHT
   + (since_ts > 0 ? (uint64_t)since_ts / tools::to_seconds(TARGET_BLOCK_TIME) : 0)
   - BLOCKS_PER_DAY * 7; // subtract a week's worth of blocks to be conservative
  LOG_PRINT_L2("Calculated blockchain height: " << approx_blockchain_height);
  return approx_blockchain_height;
}

nlohmann::json wallet2::get_staked_master_nodes()
{
  auto [success, contributed_nodes] = m_node_rpc_proxy.get_contributed_master_nodes(get_address_as_str());
  return std::move(contributed_nodes);
}

void wallet2::set_bns_cache_record(wallet2::bns_detail detail)
{
  bns_records_cache[detail.hashed_name] = std::move(detail);
}

void wallet2::delete_bns_cache_record(const std::string& hashed_name)
{
  bns_records_cache.erase(hashed_name);
}

std::unordered_map<std::string, wallet2::bns_detail> wallet2::get_bns_cache()
{
  return bns_records_cache;
}

void wallet2::set_tx_note(const crypto::hash &txid, const std::string &note)
{
  m_tx_notes[txid] = note;
}

std::string wallet2::get_tx_note(const crypto::hash &txid) const
{
  std::unordered_map<crypto::hash, std::string>::const_iterator i = m_tx_notes.find(txid);
  if (i == m_tx_notes.end())
    return std::string();
  return i->second;
}

void wallet2::set_tx_device_aux(const crypto::hash &txid, const std::string &aux)
{
  m_tx_device[txid] = aux;
}

std::string wallet2::get_tx_device_aux(const crypto::hash &txid) const
{
  std::unordered_map<crypto::hash, std::string>::const_iterator i = m_tx_device.find(txid);
  if (i == m_tx_device.end())
    return std::string();
  return i->second;
}

void wallet2::set_attribute(const std::string &key, const std::string &value)
{
  m_attributes[key] = value;
}

bool wallet2::get_attribute(const std::string &key, std::string &value) const
{
  std::unordered_map<std::string, std::string>::const_iterator i = m_attributes.find(key);
  if (i == m_attributes.end())
    return false;
  value = i->second;
  return true;
}

void wallet2::set_description(const std::string &description)
{
  set_attribute(ATTRIBUTE_DESCRIPTION, description);
}

std::string wallet2::get_description() const
{
  std::string s;
  if (get_attribute(ATTRIBUTE_DESCRIPTION, s))
    return s;
  return "";
}

const std::pair<std::map<std::string, std::string>, std::vector<std::string>>& wallet2::get_account_tags()
{
  // ensure consistency
  if (m_account_tags.second.size() != get_num_subaddress_accounts())
    m_account_tags.second.resize(get_num_subaddress_accounts(), "");
  for (const std::string& tag : m_account_tags.second)
  {
    if (!tag.empty() && m_account_tags.first.count(tag) == 0)
      m_account_tags.first.insert({tag, ""});
  }
  for (auto i = m_account_tags.first.begin(); i != m_account_tags.first.end(); )
  {
    if (std::find(m_account_tags.second.begin(), m_account_tags.second.end(), i->first) == m_account_tags.second.end())
      i = m_account_tags.first.erase(i);
    else
      ++i;
  }
  return m_account_tags;
}

void wallet2::set_account_tag(const std::set<uint32_t> &account_indices, const std::string& tag)
{
  for (uint32_t account_index : account_indices)
  {
    THROW_WALLET_EXCEPTION_IF(account_index >= get_num_subaddress_accounts(), error::wallet_internal_error, "Account index out of bound");
    if (m_account_tags.second[account_index] == tag)
      MDEBUG("This tag is already assigned to this account");
    else
      m_account_tags.second[account_index] = tag;
  }
  get_account_tags();
}

void wallet2::set_account_tag_description(const std::string& tag, const std::string& description)
{
  THROW_WALLET_EXCEPTION_IF(tag.empty(), error::wallet_internal_error, "Tag must not be empty");
  THROW_WALLET_EXCEPTION_IF(m_account_tags.first.count(tag) == 0, error::wallet_internal_error, "Tag is unregistered");
  m_account_tags.first[tag] = description;
}

std::string wallet2::sign(std::string_view data, cryptonote::subaddress_index index) const
{
  if (m_watch_only)
    throw std::logic_error{"Unable to sign with a watch-only wallet"};

  crypto::hash hash;
  crypto::cn_fast_hash(data.data(), data.size(), hash);
  const cryptonote::account_keys &keys = m_account.get_keys();
  crypto::signature signature;
  crypto::secret_key skey = keys.m_spend_secret_key;

  crypto::public_key pkey;
  if (index.is_zero())
    pkey = keys.m_account_address.m_spend_public_key;
  else
  {
    crypto::secret_key m = m_account.get_device().get_subaddress_secret_key(keys.m_view_secret_key, index);
    sc_add((unsigned char*)&skey, (unsigned char*)&m, (unsigned char*)&skey);
    secret_key_to_public_key(skey, pkey);
  }
  crypto::generate_signature(hash, pkey, skey, signature);
  std::string result{SIG_MAGIC};
  result += tools::base58::encode(tools::view_guts(signature));
  return result;
}

bool wallet2::verify(std::string_view data, const cryptonote::account_public_address &address, std::string_view signature)
{
  if (!tools::starts_with(signature, SIG_MAGIC)) {
    LOG_PRINT_L0("Signature header check error");
    return false;
  }
  crypto::hash hash;
  crypto::cn_fast_hash(data.data(), data.size(), hash);
  std::string decoded;
  if (!tools::base58::decode(signature.substr(SIG_MAGIC.size()), decoded)) {
    LOG_PRINT_L0("Signature decoding error");
    return false;
  }
  crypto::signature s;
  if (sizeof(s) != decoded.size()) {
    LOG_PRINT_L0("Signature decoding error");
    return false;
  }
  memcpy(&s, decoded.data(), sizeof(s));
  return crypto::check_signature(hash, address.m_spend_public_key, s);
}

std::string wallet2::sign_multisig_participant(std::string_view data) const
{
  CHECK_AND_ASSERT_THROW_MES(m_multisig, "Wallet is not multisig");

  crypto::hash hash;
  crypto::cn_fast_hash(data.data(), data.size(), hash);
  const cryptonote::account_keys &keys = m_account.get_keys();
  crypto::signature signature;
  crypto::generate_signature(hash, get_multisig_signer_public_key(), keys.m_spend_secret_key, signature);
  std::string result{MULTISIG_SIGNATURE_MAGIC};
  result += tools::base58::encode(tools::view_guts(signature));
  return result;
}

bool wallet2::verify_with_public_key(std::string_view data, const crypto::public_key &public_key, std::string_view signature) const
{
  if (!tools::starts_with(signature, MULTISIG_SIGNATURE_MAGIC)) {
    MERROR("Signature header check error");
    return false;
  }
  crypto::hash hash;
  crypto::cn_fast_hash(data.data(), data.size(), hash);
  std::string decoded;
  if (!tools::base58::decode(signature.substr(MULTISIG_SIGNATURE_MAGIC.size()), decoded)) {
    MERROR("Signature decoding error");
    return false;
  }
  crypto::signature s;
  if (sizeof(s) != decoded.size()) {
    MERROR("Signature decoding error");
    return false;
  }
  memcpy(&s, decoded.data(), sizeof(s));
  return crypto::check_signature(hash, public_key, s);
}
//----------------------------------------------------------------------------------------------------
static bool try_get_tx_pub_key_using_td(const tools::wallet2::transfer_details &td, crypto::public_key &pub_key)
{
  std::vector<tx_extra_field> tx_extra_fields;
  if(!parse_tx_extra(td.m_tx.extra, tx_extra_fields))
  {
    // Extra may only be partially parsed, it's OK if tx_extra_fields contains public key
  }

  if (td.m_pk_index >= tx_extra_fields.size())
    return false;

  tx_extra_pub_key pub_key_field;
  if (find_tx_extra_field_by_type(tx_extra_fields, pub_key_field, td.m_pk_index))
  {
    pub_key = pub_key_field.pub_key;
    return true;
  }

  return false;
}

crypto::public_key wallet2::get_tx_pub_key_from_received_outs(const tools::wallet2::transfer_details &td) const
{
  std::vector<tx_extra_field> tx_extra_fields;
  if(!parse_tx_extra(td.m_tx.extra, tx_extra_fields))
  {
    // Extra may only be partially parsed, it's OK if tx_extra_fields contains public key
  }

  // Due to a previous bug, there might be more than one tx pubkey in extra, one being
  // the result of a previously discarded signature.
  // For speed, since scanning for outputs is a slow process, we check whether extra
  // contains more than one pubkey. If not, the first one is returned. If yes, they're
  // checked for whether they yield at least one output
  tx_extra_pub_key pub_key_field;
  THROW_WALLET_EXCEPTION_IF(!find_tx_extra_field_by_type(tx_extra_fields, pub_key_field, 0), error::wallet_internal_error,
      "Public key wasn't found in the transaction extra");
  const crypto::public_key tx_pub_key = pub_key_field.pub_key;
  bool two_found = find_tx_extra_field_by_type(tx_extra_fields, pub_key_field, 1);
  if (!two_found) {
    // easy case, just one found
    return tx_pub_key;
  }

  // more than one, loop and search
  const cryptonote::account_keys& keys = m_account.get_keys();
  size_t pk_index = 0;
  hw::device &hwdev = m_account.get_device();

  while (find_tx_extra_field_by_type(tx_extra_fields, pub_key_field, pk_index++)) {
    const crypto::public_key tx_pub_key = pub_key_field.pub_key;
    crypto::key_derivation derivation;
    bool r = hwdev.generate_key_derivation(tx_pub_key, keys.m_view_secret_key, derivation);
    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key derivation");

    for (size_t i = 0; i < td.m_tx.vout.size(); ++i)
    {
      tx_scan_info_t tx_scan_info;
      check_acc_out_precomp(td.m_tx.vout[i], derivation, {}, i, tx_scan_info);
      if (!tx_scan_info.error && tx_scan_info.received)
        return tx_pub_key;
    }
  }

  // we found no key yielding an output, but it might be in the additional
  // tx pub keys only, which we do not need to check, so return the first one
  return tx_pub_key;
}

bool wallet2::export_key_images_to_file(const fs::path& filename, bool requested_only) const
{
  // NOTE: Exported Key Image File
  // [(magic bytes) (ciphertext..................................................................................) (hashed ciphertext signature)]
  // [              ((transfer array offset*) (spend public key) (view public key) {(key image) (signature), ...})                              ]
  // *The offset in the wallet's transfers this exported key image file contains.

  PERF_TIMER(__FUNCTION__);
  std::pair<size_t, std::vector<std::pair<crypto::key_image, crypto::signature>>> ski = export_key_images(requested_only);
  const cryptonote::account_public_address &keys = get_account().get_keys().m_account_address;
  std::string data;
  data.reserve(sizeof(uint32_t) + ski.second.size() * (sizeof(crypto::key_image) + sizeof(crypto::signature)) + 2 * sizeof(crypto::public_key));
  data.resize(sizeof(uint32_t));
  oxenc::write_host_as_little<uint32_t>(ski.first, data.data());
  data += tools::view_guts(keys.m_spend_public_key);
  data += tools::view_guts(keys.m_view_public_key);
  for (const auto &i: ski.second)
  {
    data += tools::view_guts(i.first);
    data += tools::view_guts(i.second);
  }

  // encrypt data, keep magic plaintext
  PERF_TIMER(export_key_images_encrypt);
  std::string ciphertext{KEY_IMAGE_EXPORT_FILE_MAGIC};
  ciphertext += encrypt_with_view_secret_key(data);
  return tools::dump_file(filename, ciphertext);
}

//----------------------------------------------------------------------------------------------------
std::pair<size_t, std::vector<std::pair<crypto::key_image, crypto::signature>>> wallet2::export_key_images(bool requested_only) const
{
  PERF_TIMER(export_key_images_raw);
  std::vector<std::pair<crypto::key_image, crypto::signature>> ski;

  size_t offset = 0;

  if (requested_only)
  {
    while (offset < m_transfers.size() && !m_transfers[offset].m_key_image_request)
      ++offset;
  }

  ski.reserve(m_transfers.size() - offset);
  for (size_t n = offset; n < m_transfers.size(); ++n)
  {
    const transfer_details &td = m_transfers[n];

    // get ephemeral public key
    THROW_WALLET_EXCEPTION_IF(td.m_internal_output_index >= td.m_tx.vout.size(), error::wallet_internal_error, "tx output index out of bounds");
    const cryptonote::tx_out &out = td.m_tx.vout[td.m_internal_output_index];
    const crypto::public_key* pkey_ptr = nullptr;
    if (const auto* tx_key = std::get_if<txout_to_key>(&out.target))
      pkey_ptr = &tx_key->key;
    else if (const auto* zarc = std::get_if<cryptonote::tx_out_zyphora>(&out.target))
      pkey_ptr = &zarc->stealth_address;
    THROW_WALLET_EXCEPTION_IF(!pkey_ptr, error::wallet_internal_error, "Output is not txout_to_key or tx_out_zyphora");
    const auto pkey = *pkey_ptr;

    crypto::public_key tx_pub_key;
    if (!try_get_tx_pub_key_using_td(td, tx_pub_key))
    {
      // TODO(doyle): TODO(beldex): Fallback to old get tx pub key method for
      // incase for now. But we need to go find out why we can't just use
      // td.m_pk_index for everything? If we were able to decode the output
      // using that, why not use it for everthing?
      tx_pub_key = get_tx_pub_key_from_received_outs(td);
    }
    const std::vector<crypto::public_key> additional_tx_pub_keys = get_additional_tx_pub_keys_from_extra(td.m_tx);

    // generate ephemeral secret key
    crypto::key_image ki;
    cryptonote::keypair in_ephemeral;
    bool r = cryptonote::generate_key_image_helper(m_account.get_keys(), m_subaddresses, pkey, tx_pub_key, additional_tx_pub_keys, td.m_internal_output_index, in_ephemeral, ki, m_account.get_device());

    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key image");

    THROW_WALLET_EXCEPTION_IF(td.m_key_image_known && !td.m_key_image_partial && ki != td.m_key_image,
        error::wallet_internal_error, "key_image generated not matched with cached key image");
    THROW_WALLET_EXCEPTION_IF(in_ephemeral.pub != pkey,
        error::wallet_internal_error, "key_image generated ephemeral public key not matched with output_key");

    // sign the key image with the output secret key
    auto& ki_s = ski.emplace_back();
    ki_s.first = td.m_key_image;
    crypto::generate_key_image_signature(ki_s.first, pkey, in_ephemeral.sec, ki_s.second);
  }
  return std::make_pair(offset, ski);
}

uint64_t wallet2::import_key_images_from_file(const fs::path& filename, uint64_t& spent, uint64_t& unspent)
{
  PERF_TIMER(__FUNCTION__);
  std::string data;
  bool r = tools::slurp_file(filename, data);

  THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, std::string(tr("failed to read file ")) + filename.u8string());

  if (!tools::starts_with(data, KEY_IMAGE_EXPORT_FILE_MAGIC))
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string("Bad key image export file magic in ") + filename.u8string());
  }

  try
  {
    PERF_TIMER(import_key_images_decrypt);
    data = decrypt_with_view_secret_key(std::string_view{data}.substr(KEY_IMAGE_EXPORT_FILE_MAGIC.size())).view();
  }
  catch (const std::exception &e)
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string("Failed to decrypt ") + filename.u8string() + ": " + e.what());
  }

  const size_t headerlen = 4 + 2 * sizeof(crypto::public_key);
  THROW_WALLET_EXCEPTION_IF(data.size() < headerlen, error::wallet_internal_error, std::string("Bad data size from file ") + filename.u8string());

  uint32_t offset = oxenc::load_little_to_host<uint32_t>(data.data());
  THROW_WALLET_EXCEPTION_IF(offset > m_transfers.size(), error::wallet_internal_error, "Offset larger than known outputs");

  // Validate embedded spend/view public keys
  {
    crypto::public_key public_spend_key, public_view_key;
    std::memcpy(&public_spend_key, &data[sizeof(offset)], sizeof(public_spend_key));
    std::memcpy(&public_view_key, &data[sizeof(offset) + sizeof(public_spend_key)], sizeof(public_view_key));

    const cryptonote::account_public_address &keys = get_account().get_keys().m_account_address;
    if (public_spend_key != keys.m_spend_public_key || public_view_key != keys.m_view_public_key)
    {
      THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string( "Key images from ") + filename.u8string() + " are for a different account");
    }
  }

  const size_t record_size        = sizeof(crypto::key_image) + sizeof(crypto::signature);
  const size_t record_buffer_size = data.size() - headerlen;
  THROW_WALLET_EXCEPTION_IF(record_buffer_size % record_size, error::wallet_internal_error, std::string("Bad data size from file ") + filename.u8string());

  const size_t num_records = record_buffer_size / record_size;
  std::vector<std::pair<crypto::key_image, crypto::signature>> ski(num_records);
  for (size_t n = 0; n < num_records; ++n)
  {
    size_t const key_image_offset = n * record_size;
    size_t const signature_offset = key_image_offset + sizeof(key_image);
    std::pair<crypto::key_image, crypto::signature> &pair = ski[n];
    std::memcpy(&pair.first,  &data[headerlen + key_image_offset], sizeof(key_image));
    std::memcpy(&pair.second, &data[headerlen + signature_offset], sizeof(signature));
  }

  return import_key_images(ski, offset, spent, unspent);
}

//----------------------------------------------------------------------------------------------------
uint64_t wallet2::import_key_images(const std::vector<std::pair<crypto::key_image, crypto::signature>> &signed_key_images, size_t offset, uint64_t &spent, uint64_t &unspent, bool check_spent)
{
  PERF_TIMER(import_key_images_lots);

  THROW_WALLET_EXCEPTION_IF(offset > m_transfers.size(), error::wallet_internal_error, "Offset larger than known outputs");
  THROW_WALLET_EXCEPTION_IF(signed_key_images.size() > m_transfers.size() - offset, error::wallet_internal_error,
      "The blockchain is out of date compared to the signed key images");

  spent   = 0;
  unspent = 0;
  if (signed_key_images.empty() && offset == 0)
  {
    return 0;
  }

  std::vector<std::string> key_images{};
  key_images.reserve(signed_key_images.size());

  PERF_TIMER_START(import_key_images_A_validate_and_extract_key_images);
  for (size_t n = 0; n < signed_key_images.size(); ++n)
  {
    const transfer_details &td = m_transfers[n + offset];
    const crypto::key_image &key_image = signed_key_images[n].first;
    const crypto::signature &signature = signed_key_images[n].second;

    // get ephemeral public key
    THROW_WALLET_EXCEPTION_IF(td.m_internal_output_index >= td.m_tx.vout.size(), error::wallet_internal_error, "tx output index out of bounds");
    const cryptonote::tx_out &out = td.m_tx.vout[td.m_internal_output_index];
    const crypto::public_key* pkey_ptr = nullptr;
    if (const auto* tx_key = std::get_if<txout_to_key>(&out.target))
      pkey_ptr = &tx_key->key;
    else if (const auto* zarc = std::get_if<cryptonote::tx_out_zyphora>(&out.target))
      pkey_ptr = &zarc->stealth_address;
    THROW_WALLET_EXCEPTION_IF(!pkey_ptr, error::wallet_internal_error, "Non txout_to_key or tx_out_zyphora output found");
    const auto& pkey = *pkey_ptr;

    std::string const key_image_str = tools::type_to_hex(key_image);
    if (!td.m_key_image_known || !(key_image == td.m_key_image))
    {
      THROW_WALLET_EXCEPTION_IF(!(rct::scalarmultKey(rct::ki2rct(key_image), rct::curveOrder()) == rct::identity()),
          error::wallet_internal_error, "Key image out of validity domain: input " + std::to_string(n + offset) + "/"
          + std::to_string(signed_key_images.size()) + ", key image " + key_image_str);

      // TODO(beldex): This can fail in a worse-case scenario. We re-sort flashes
      // when they arrive out of order (i.e. flash is confirmed in mempool and
      // gets inserted into m_transfers in a different order from the order they
      // are committed to the blockchain).

      // If a watch only wallet sees a flash and the main wallet doesn't, then
      // for that block, export_key_images will fail temporarily until the
      // block is commited and the wallets sorts its transfers into a finalized
      // canonical ordering.
      THROW_WALLET_EXCEPTION_IF(!crypto::check_key_image_signature(key_image, pkey, signature),
          error::signature_check_failed, std::to_string(n + offset) + "/"
          + std::to_string(signed_key_images.size()) + ", key image " + key_image_str
          + ", signature " + tools::type_to_hex(signature) + ", pubkey " + tools::type_to_hex(pkey));
    }
    key_images.push_back(key_image_str);
  }
  PERF_TIMER_STOP(import_key_images_A_validate_and_extract_key_images);

  PERF_TIMER_START(import_key_images_B_update_wallet_key_images);
  for (size_t n = 0; n < signed_key_images.size(); ++n)
  {
    m_transfers[n + offset].m_key_image = signed_key_images[n].first;
    m_key_images[m_transfers[n + offset].m_key_image] = n + offset;
    m_transfers[n + offset].m_key_image_known = true;
    m_transfers[n + offset].m_key_image_request = false;
    m_transfers[n + offset].m_key_image_partial = false;
  }
  PERF_TIMER_STOP(import_key_images_B_update_wallet_key_images);
  nlohmann::json req_params{
    {"key_images", key_images}
  };

  nlohmann::json is_key_image_spent_response;
  if(check_spent)
  {
    PERF_TIMER(import_key_images_RPC);
    is_key_image_spent_response = m_http_client.json_rpc("is_key_image_spent", req_params);
    THROW_WALLET_EXCEPTION_IF(is_key_image_spent_response["status"].get<std::string_view>() == rpc::STATUS_BUSY, error::daemon_busy, "is_key_image_spent");
    THROW_WALLET_EXCEPTION_IF(is_key_image_spent_response["status"].get<std::string_view>() != rpc::STATUS_OK, error::is_key_image_spent_error, is_key_image_spent_response["status"].get<std::string>());
    THROW_WALLET_EXCEPTION_IF(is_key_image_spent_response["spent_status"].size() != signed_key_images.size(), error::wallet_internal_error,
      "daemon returned wrong response for is_key_image_spent, wrong amounts count = " +
      std::to_string(is_key_image_spent_response["spent_status"].size()) + ", expected " +  std::to_string(signed_key_images.size()));
    for (size_t n = 0; n < is_key_image_spent_response["spent_status"].size(); ++n)
    {
      transfer_details &td = m_transfers[n + offset];
      td.m_spent = is_key_image_spent_response["spent_status"][n].get<int>() != static_cast<int>(rpc::IS_KEY_IMAGE_SPENT::SPENT::UNSPENT);
    }
  }
  std::unordered_set<crypto::hash> spent_txids;   // For each spent key image, search for a tx in m_transfers that uses it as input.
  std::vector<size_t> swept_transfers;            // If such a spending tx wasn't found in m_transfers, this means the spending tx
                                                  // was created by sweep_all, so we can't know the spent height and other detailed info.
  std::unordered_map<crypto::key_image, crypto::hash> spent_key_images;

  PERF_TIMER_START(import_key_images_C);
  for (const transfer_details &td: m_transfers)
  {
    for (const cryptonote::txin_v& in : td.m_tx.vin)
    {
      if (std::holds_alternative<cryptonote::txin_to_key>(in) || std::holds_alternative<cryptonote::txin_zy_input>(in))
        spent_key_images.insert(std::make_pair(get_input_key_image(in), td.m_txid));
    }
  }
  PERF_TIMER_STOP(import_key_images_C);

  // accumulate outputs before the updated data
  for(size_t i = 0; i < offset; ++i)
  {
    const transfer_details &td = m_transfers[i];
    if (td.m_frozen || td.m_token_id != crypto::null_tid)
      continue;
    uint64_t amount = td.amount();
    if (td.m_spent)
      spent += amount;
    else
      unspent += amount;
  }

  PERF_TIMER_START(import_key_images_D);
  for(size_t i = 0; i < signed_key_images.size(); ++i)
  {
    const transfer_details &td = m_transfers[i + offset];
    if (td.m_frozen)
      continue;
    uint64_t amount = td.amount();
    if (td.m_token_id == crypto::null_tid)
    {
      if (td.m_spent)
        spent += amount;
      else
        unspent += amount;
    }
    LOG_PRINT_L2("Transfer " << i << ": " << print_money(amount) << " (" << td.m_global_output_index << "): "
        << (td.m_spent ? "spent" : "unspent") << " (key image " << key_images[i] << ")");

    if (i < is_key_image_spent_response["spent_status"].size() && is_key_image_spent_response["spent_status"][i].get<int>() == static_cast<int>(rpc::IS_KEY_IMAGE_SPENT::SPENT::BLOCKCHAIN))
    {
      const std::unordered_map<crypto::key_image, crypto::hash>::const_iterator skii = spent_key_images.find(td.m_key_image);
      if (skii == spent_key_images.end())
        swept_transfers.push_back(i);
      else
        spent_txids.insert(skii->second);
    }
  }
  PERF_TIMER_STOP(import_key_images_D);

  MDEBUG("Total: " << print_money(spent) << " spent, " << print_money(unspent) << " unspent");

  if (check_spent)
  {
    // query outgoing txes
    PERF_TIMER_START(import_key_images_E);
    nlohmann::json get_transactions_params{
      {"txs_hashes", hashes_to_hex(spent_txids.begin(), spent_txids.end())},
      {"data", true}
    };
    auto gettxs_res = m_http_client.json_rpc("get_transactions", get_transactions_params);
    PERF_TIMER_STOP(import_key_images_E);

    // process each outgoing tx
    PERF_TIMER_START(import_key_images_F);
    auto spent_txid = spent_txids.begin();
    hw::device &hwdev =  m_account.get_device();
    auto it = spent_txids.begin();
    for (const auto& e : gettxs_res["txs"])
    {
      if (e.contains("in_pool") && e["in_pool"].get<int>() != 0)
      {
        THROW_WALLET_EXCEPTION_IF(true, error::wallet_internal_error, "spent tx isn't supposed to be in txpool");
      }

      cryptonote::transaction spent_tx;
      crypto::hash spnet_txid_parsed;
      THROW_WALLET_EXCEPTION_IF(!get_pruned_tx(e, spent_tx, spnet_txid_parsed), error::wallet_internal_error, "Failed to get tx from daemon");
      THROW_WALLET_EXCEPTION_IF(!(spnet_txid_parsed == *it), error::wallet_internal_error, "parsed txid mismatch");
      ++it;

      // get received (change) amount
      uint64_t tx_money_got_in_outs = 0;
      std::map<crypto::token_id, uint64_t> token_received;
      std::map<crypto::token_id, uint64_t> token_spent;

      const cryptonote::account_keys& keys = m_account.get_keys();
      const crypto::public_key tx_pub_key = get_tx_pub_key_from_extra(spent_tx);
      crypto::key_derivation derivation;
      bool r = hwdev.generate_key_derivation(tx_pub_key, keys.m_view_secret_key, derivation);
      THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key derivation");
      const std::vector<crypto::public_key> additional_tx_pub_keys = get_additional_tx_pub_keys_from_extra(spent_tx);
      std::vector<crypto::key_derivation> additional_derivations;
      for (size_t i = 0; i < additional_tx_pub_keys.size(); ++i)
      {
        additional_derivations.push_back({});
        r = hwdev.generate_key_derivation(additional_tx_pub_keys[i], keys.m_view_secret_key, additional_derivations.back());
        THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key derivation");
      }
      size_t output_index = 0;
      // HF22: native rct arrays are compacted to non-zyphora outputs; track a
      // separate index for decodeRct (advances only for native outputs).
      size_t rct_index = 0;
      bool miner_tx = cryptonote::is_coinbase(spent_tx);
      for (const cryptonote::tx_out& out : spent_tx.vout)
      {
        tx_scan_info_t tx_scan_info;
        check_acc_out_precomp(out, derivation, additional_derivations, output_index, tx_scan_info);
        THROW_WALLET_EXCEPTION_IF(tx_scan_info.error, error::wallet_internal_error, "check_acc_out_precomp failed");
        if (tx_scan_info.received)
        {
          if (tx_scan_info.money_transfered == 0 && !miner_tx)
          {
            if (std::holds_alternative<cryptonote::tx_out_zyphora>(out.target))
            {
              const auto& zout = std::get<cryptonote::tx_out_zyphora>(out.target);
              uint64_t amount = 0;
              crypto::token_id token_id{};
              rct::key amount_mask{}, token_blinding_mask{};
              bool decoded = cryptonote::decode_zyphora_output(
                  keys, zout, tx_scan_info.received->derivation, output_index,
                  amount, token_id, amount_mask, token_blinding_mask);
              if (decoded)
              {
                tx_scan_info.money_transfered = amount;
                tx_scan_info.token_id = token_id;
              }
            }
            else
            {
              rct::key mask;
              tx_scan_info.money_transfered = tools::decodeRct(spent_tx.rct_signatures, tx_scan_info.received->derivation, output_index, rct_index, mask, hwdev);
            }
          }
          THROW_WALLET_EXCEPTION_IF(tx_money_got_in_outs >= std::numeric_limits<uint64_t>::max() - tx_scan_info.money_transfered,
              error::wallet_internal_error, "Overflow in received amounts");

          if (tx_scan_info.token_id == crypto::null_tid)
            tx_money_got_in_outs += tx_scan_info.money_transfered;
          else
            token_received[tx_scan_info.token_id] += tx_scan_info.money_transfered;
        }
        if (!std::holds_alternative<cryptonote::tx_out_zyphora>(out.target))
          ++rct_index;
        ++output_index;
      }

      // get spent amount
      uint64_t tx_money_spent_in_ins = 0;
      uint32_t subaddr_account = (uint32_t)-1;
      std::set<uint32_t> subaddr_indices;
      for (const cryptonote::txin_v& in : spent_tx.vin)
      {
        const bool is_native_input = std::holds_alternative<cryptonote::txin_to_key>(in);
        const bool is_zy_input = std::holds_alternative<cryptonote::txin_zy_input>(in);
        if (!is_native_input && !is_zy_input)
          continue;
        auto it = m_key_images.find(get_input_key_image(in));
        if (it != m_key_images.end())
        {
          THROW_WALLET_EXCEPTION_IF(it->second >= m_transfers.size(), error::wallet_internal_error, std::string("Key images cache contains illegal transfer offset: ") + std::to_string(it->second) + std::string(" m_transfers.size() = ") + std::to_string(m_transfers.size()));
          const transfer_details& td = m_transfers[it->second];
          const uint64_t amount = td.amount();
          if (is_native_input)
          {
            const uint64_t input_amount = var::get<cryptonote::txin_to_key>(in).amount;
            THROW_WALLET_EXCEPTION_IF(input_amount > 0 && input_amount != td.amount(), error::wallet_internal_error,
                std::string("Inconsistent amount in tx input: got ") + print_money(input_amount) +
                std::string(", expected ") + print_money(td.amount()));
            tx_money_spent_in_ins += amount;
            LOG_PRINT_L0("Spent money: " << print_money(amount) << ", with tx: " << *spent_txid);
          }
          else
          {
            token_spent[td.get_token_id()] += amount;
            LOG_PRINT_L0("Spent token: " << amount << " atomic units, token_id "
                << tools::type_to_hex(td.get_token_id()) << ", with tx: " << *spent_txid);
          }
          set_spent(it->second, e["block_height"]);
          if (m_callback)
            m_callback->on_money_spent(e["block_height"], *spent_txid, spent_tx, amount, td.get_token_id(), spent_tx, td.m_subaddr_index);
          if (subaddr_account != (uint32_t)-1 && subaddr_account != td.m_subaddr_index.major)
            LOG_PRINT_L0("WARNING: This tx spends outputs received by different subaddress accounts, which isn't supposed to happen");
          subaddr_account = td.m_subaddr_index.major;
          subaddr_indices.insert(td.m_subaddr_index.minor);
        }
      }

      // create outgoing payment
      process_outgoing(*spent_txid, spent_tx, e["block_height"].get<uint64_t>(), e["block_timestamp"].get<uint64_t>(), tx_money_spent_in_ins, tx_money_got_in_outs, subaddr_account, subaddr_indices);

      // HF22: If this transaction spent privacy tokens, deduce the amount
      // sent to others (spent - change) and populate a fake destination entry
      // so the wallet correctly tracks the token transfer amount.
      if (!token_spent.empty())
      {
        auto conf_it = m_confirmed_txs.find(*spent_txid);
        if (conf_it != m_confirmed_txs.end())
        {
          for (const auto& [tid, spent_amt] : token_spent)
          {
            uint64_t change_amt = 0;
            if (auto it = token_received.find(tid); it != token_received.end())
              change_amt = it->second;
            
            if (spent_amt > change_amt)
            {
              cryptonote::tx_destination_entry fake_dest;
              fake_dest.amount = spent_amt - change_amt;
              fake_dest.token_id = tid;
              conf_it->second.m_dests.push_back(fake_dest);
            }
          }
        }
      }

      // erase corresponding incoming payment
      for (auto j = m_payments.begin(); j != m_payments.end(); )
      {
        if (j->second.m_tx_hash == *spent_txid)
          j = m_payments.erase(j);
        else
          ++j;
      }

      ++spent_txid;
    }
    PERF_TIMER_STOP(import_key_images_F);

    PERF_TIMER_START(import_key_images_G);
    for (size_t n : swept_transfers)
    {
      const transfer_details& td = m_transfers[n];
      confirmed_transfer_details pd;
      pd.m_change    = (uint64_t)-1;                        // change is unknown
      pd.m_amount_in = pd.m_amount_out = td.amount();       // fee is unknown
      pd.m_block_height                = 0;                 // spent block height is unknown
      const crypto::hash &spent_txid   = crypto::null_hash; // spent txid is unknown
      bool stake                       = master_nodes::tx_get_staking_components(td.m_tx, nullptr /*stake*/, td.m_txid);
      pd.m_pay_type = stake ? wallet::pay_type::stake : wallet::pay_type::out;
      m_confirmed_txs.insert(std::make_pair(spent_txid, pd));
    }
    PERF_TIMER_STOP(import_key_images_G);
  }

  // this can be 0 if we do not know the height
  return m_transfers[signed_key_images.size() + offset - 1].m_block_height;
}

bool wallet2::import_key_images(std::vector<crypto::key_image> key_images, size_t offset, std::optional<std::unordered_set<size_t>> selected_transfers)
{
  if (key_images.size() + offset > m_transfers.size())
  {
    LOG_PRINT_L1("More key images returned that we know outputs for");
    return false;
  }
  for (size_t ki_idx = 0; ki_idx < key_images.size(); ++ki_idx)
  {
    const size_t transfer_idx = ki_idx + offset;
    if (selected_transfers && !selected_transfers->count(transfer_idx))
      continue;

    transfer_details &td = m_transfers[transfer_idx];
    if (td.m_key_image_known && !td.m_key_image_partial && td.m_key_image != key_images[ki_idx])
      LOG_PRINT_L0("WARNING: imported key image differs from previously known key image at index " << ki_idx << ": trusting imported one");
    td.m_key_image = key_images[ki_idx];
    m_key_images[td.m_key_image] = transfer_idx;
    td.m_key_image_known = true;
    td.m_key_image_request = false;
    td.m_key_image_partial = false;
    m_pub_keys[td.get_public_key()] = transfer_idx;
  }

  return true;
}

bool wallet2::import_key_images(signed_tx_set & signed_tx, size_t offset, bool only_selected_transfers)
{
  std::unordered_set<size_t> selected_transfers;
  if (only_selected_transfers)
    for (const pending_tx & ptx : signed_tx.ptx)
      for (const size_t s: ptx.selected_transfers)
        selected_transfers.insert(s);

  return import_key_images(signed_tx.key_images, offset, only_selected_transfers ? std::make_optional(std::move(selected_transfers)) : std::nullopt);
}

/*
  In background sync mode, we use just the view key when the wallet is scanning
  to identify all txs where:

    1. We received an output.
    2. We spent an output.
    3. We *may* have spent a received output but we didn't know for sure because
       the spend key was not loaded while background sync was enabled.

  When the user is ready to use the spend key again, we call this function to
  process all those background synced transactions with the spend key loaded,
  so that we can properly generate key images for the transactions which we
  we were not able to do so for while background sync was enabled. This allows
  us to determine *all* receives and spends the user completed while the wallet
  had background sync enabled. Once this function completes, we can continue
  scanning from where the background sync left off.

  Txs of type 3 (txs which we *may* have spent received output(s)) are txs where
  1+ rings contain an output that the user received and the wallet does not know
  the associated key image for that output. We don't know if the user spent in
  this type of tx or not. This function will generate key images for all outputs
  we don't know key images for, and then check if those outputs were spent in
  the txs of type 3.

  By storing this type of "plausible spend tx" when scanning in background sync
  mode, we avoid the need to query the daemon with key images when background
  sync mode is disabled to see if those key images were spent. This would
  reveal key images to 3rd party nodes for users who don't run their own.
  Although this is not a perfect solution to avoid revealing key images to a 3rd
  party node (since tx submission trivially reveals key images to a node), it's
  probably better than revealing *unused* key images to a 3rd party node, which
  would enable the 3rd party to deduce that a tx is spending an output at least
  X old when the key image is included in the chain.
*/
void wallet2::process_background_cache(const background_sync_data_t &background_sync_data, const hashchain &background_synced_chain, uint64_t last_block_reward)
{
  // We expect the spend key to be in a decrypted state while
  // m_processing_background_cache is true
  m_processing_background_cache = true;
  auto done_processing = epee::misc_utils::create_scope_leave_handler_shared([&, this]() {
    m_processing_background_cache = false;
  });

  if (m_background_syncing || m_multisig || m_watch_only || key_on_device())
    return;

  if (!background_sync_data.first_refresh_done)
  {
    MDEBUG("Skipping processing background cache, background cache has not synced yet");
    return;
  }

  // Skip processing if wallet cache is synced higher than background cache
  const uint64_t current_height = m_blockchain.size();
  const uint64_t background_height = background_synced_chain.size();
  MDEBUG("Background cache height " << background_height << " , wallet height " << current_height);
  if (current_height > background_height)
  {
    MWARNING("Skipping processing background cache, synced height is higher than background cache");
    return;
  }

  if (m_refresh_from_block_height  < background_sync_data.wallet_refresh_from_block_height ||
      m_subaddress_lookahead_major > background_sync_data.subaddress_lookahead_major ||
      m_subaddress_lookahead_minor > background_sync_data.subaddress_lookahead_minor ||
      m_refresh_type               < background_sync_data.wallet_refresh_type)
  {
    MWARNING("Skipping processing background cache, background wallet sync settings did not match main wallet's");
    MDEBUG("Wallet settings: " <<
      ", m_refresh_from_block_height: "  << m_refresh_from_block_height  << " vs " << background_sync_data.wallet_refresh_from_block_height <<
      ", m_subaddress_lookahead_major: " << m_subaddress_lookahead_major << " vs " << background_sync_data.subaddress_lookahead_major <<
      ", m_subaddress_lookahead_minor: " << m_subaddress_lookahead_minor << " vs " << background_sync_data.subaddress_lookahead_minor <<
      ", m_refresh_type: "               << m_refresh_type               << " vs " << background_sync_data.wallet_refresh_type);
    return;
  }

  // Sort background synced txs in the order they appeared in the cache so that
  // we process them in the order they appeared in the chain. Thus if tx2 spends
  // from tx1, we will know because tx1 is processed before tx2.
  std::vector<std::pair<crypto::hash, background_synced_tx_t>> sorted_bgs_cache(background_sync_data.txs.begin(), background_sync_data.txs.end());
  std::sort(sorted_bgs_cache.begin(), sorted_bgs_cache.end(),
    [](const std::pair<crypto::hash, background_synced_tx_t>& l, const std::pair<crypto::hash, background_synced_tx_t>& r)
      {
        uint64_t left_index = l.second.index_in_background_sync_data;
        uint64_t right_index = r.second.index_in_background_sync_data;
        THROW_WALLET_EXCEPTION_IF(
            (left_index < right_index && l.second.height > r.second.height) ||
            (left_index > right_index && l.second.height < r.second.height),
            error::wallet_internal_error, "Unexpected background sync data order");
        return left_index < right_index;
      });

  // All txs in the background cache should have height >= sync start height,
  // but not fatal if not
  if (!sorted_bgs_cache.empty() && sorted_bgs_cache[0].second.height < background_sync_data.start_height)
    MWARNING("First tx in background cache has height (" << sorted_bgs_cache[0].second.height << ") lower than sync start height (" << background_sync_data.start_height << ")");

  // We want to process all background synced txs in order to make sure
  // the wallet state updates correctly. First we remove all txs from the wallet
  // from before the background sync start height, then re-process them in
  // chronological order. The background cache should contain a superset of
  // *all* the wallet's txs from after the background sync start height.
  MDEBUG("Processing " << background_sync_data.txs.size() << " background synced txs starting from height " << background_sync_data.start_height);
  detached_blockchain_data dbd = detach_blockchain(background_sync_data.start_height);

  for (const auto &bgs_tx : sorted_bgs_cache)
  {
    MDEBUG("Processing background synced tx " << bgs_tx.first);

    process_new_transaction(bgs_tx.first, bgs_tx.second.tx, bgs_tx.second.output_indices, bgs_tx.second.height, cryptonote::hf::none, bgs_tx.second.block_timestamp,
        cryptonote::is_coinbase(bgs_tx.second.tx), false/*pool*/, false, bgs_tx.second.double_spend_seen, {}, {}, true/*ignore_callbacks*/);

    // Re-set destination addresses if they were previously set
    if (m_confirmed_txs.find(bgs_tx.first) != m_confirmed_txs.end() &&
        dbd.detached_confirmed_txs_dests.find(bgs_tx.first) != dbd.detached_confirmed_txs_dests.end())
    {
      m_confirmed_txs[bgs_tx.first].m_dests = std::move(dbd.detached_confirmed_txs_dests[bgs_tx.first]);
    }
  }

  m_blockchain = background_synced_chain;
  m_last_block_reward = last_block_reward;

  MDEBUG("Finished processing background sync data");
}
//----------------------------------------------------------------------------------------------------
void wallet2::reset_background_sync_data(background_sync_data_t &background_sync_data)
{
  background_sync_data.first_refresh_done = false;
  background_sync_data.start_height = get_blockchain_current_height();
  background_sync_data.txs.clear();

  background_sync_data.wallet_refresh_from_block_height = m_refresh_from_block_height;
  background_sync_data.subaddress_lookahead_major = m_subaddress_lookahead_major;
  background_sync_data.subaddress_lookahead_minor = m_subaddress_lookahead_minor;
  background_sync_data.wallet_refresh_type = m_refresh_type;
}
//----------------------------------------------------------------------------------------------------
void wallet2::store_background_cache(const crypto::chacha_key &custom_background_key, const bool do_reset_background_sync_data)
{
  MDEBUG("Storing background cache (do_reset_background_sync_data=" << do_reset_background_sync_data << ")");

  THROW_WALLET_EXCEPTION_IF(m_background_sync_type != BackgroundSyncCustomPassword, error::wallet_internal_error,
      "Can only write a background cache when using a custom background password");
  THROW_WALLET_EXCEPTION_IF(m_wallet_file.empty(), error::wallet_internal_error,
      "No wallet file known, can't store background cache");

  std::unique_ptr<wallet2> background_w2(new wallet2(m_nettype));
  background_w2->prepare_file_names(make_background_wallet_file_name(m_wallet_file.string()));

  // Make sure background wallet is opened by this wallet
  THROW_WALLET_EXCEPTION_IF(!lock_background_keys_file(background_w2->m_keys_file.string()),
      error::background_wallet_already_open, background_w2->m_wallet_file.string());

  // Load a background wallet2 instance using this wallet2 instance
  std::string this_wallet2 = ::serialization::dump_binary(*this);
  THROW_WALLET_EXCEPTION_IF(this_wallet2.empty(), error::wallet_internal_error, "Failed to serialize wallet cache");

  background_w2->clear();
  try {
    ::serialization::parse_binary(this_wallet2, *background_w2);
  } catch (...) {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, "Failed to deserialize wallet cache");
  }
  // Clear sensitive data from background cache not needed to sync
  background_w2->clear_user_data();

  background_w2->m_is_background_wallet = true;
  if (do_reset_background_sync_data)
    reset_background_sync_data(background_w2->m_background_sync_data);
  else
    background_w2->m_background_sync_data = m_background_sync_data;
  background_w2->m_background_syncing = true;

  background_w2->m_custom_background_key = std::optional<crypto::chacha_key>(custom_background_key);
  background_w2->m_background_sync_type = m_background_sync_type;
  background_w2->store();

  MDEBUG("Background cache stored (" << background_w2->m_transfers.size() << " transfers, " << background_w2->m_background_sync_data.txs.size() << " background synced txs)");
}
//----------------------------------------------------------------------------------------------------
void wallet2::store_background_keys(const crypto::chacha_key &custom_background_key)
{
  MDEBUG("Storing background keys");

  THROW_WALLET_EXCEPTION_IF(m_wallet_file.empty(), error::wallet_internal_error,
      "No wallet file known, can't store background keys");

  const std::string background_keys_file = make_background_keys_file_name(m_wallet_file.string());
  bool r = store_keys(background_keys_file, custom_background_key, false/*watch_only*/, true/*background_keys_file*/);
  THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, background_keys_file);
  THROW_WALLET_EXCEPTION_IF(!is_background_keys_file_locked(), error::wallet_internal_error, background_keys_file + "\" should be locked");

  // GUI uses the address file to differentiate non-mainnet wallets in the UI
  const std::string background_address_file = make_background_wallet_file_name(m_wallet_file.string()) + ".address.txt";
  if (m_nettype != MAINNET && !fs::exists(background_address_file))
  {
    r = tools::dump_file(background_address_file, m_account.get_public_address_str(m_nettype));
    if (!r) MERROR("String with address text not saved");
  }

  MDEBUG("Background keys stored");
}
//----------------------------------------------------------------------------------------------------
void wallet2::write_background_sync_wallet(const epee::wipeable_string &wallet_password, const epee::wipeable_string &background_cache_password)
{
  MDEBUG("Storing background sync wallet");
  THROW_WALLET_EXCEPTION_IF(m_background_sync_type != BackgroundSyncCustomPassword, error::wallet_internal_error,
      "Can only write a background sync wallet when using a custom background password");
  THROW_WALLET_EXCEPTION_IF(m_background_syncing || m_is_background_wallet, error::wallet_internal_error,
      "Can't write background sync wallet from an existing background cache");
  THROW_WALLET_EXCEPTION_IF(wallet_password == background_cache_password,
      error::background_custom_password_same_as_wallet_password);

  // Set the background encryption key
  crypto::chacha_key custom_background_key;
  get_custom_background_key(background_cache_password, custom_background_key, m_kdf_rounds);

  // Keep the background encryption key in memory so the main wallet can update
  // the background cache when it stores the main wallet cache
  m_custom_background_key = std::optional<crypto::chacha_key>(custom_background_key);

  if (m_wallet_file.empty() || m_keys_file.empty())
    return;

  // Save background keys file, then background cache, then update main wallet settings
  store_background_keys(custom_background_key);
  store_background_cache(custom_background_key, true/*do_reset_background_sync_data*/);
  bool r = store_keys(m_keys_file, wallet_password, false/*watch_only*/);
  THROW_WALLET_EXCEPTION_IF(!r, error::file_save_error, m_keys_file);

  MDEBUG("Background sync wallet saved successfully");
}
//----------------------------------------------------------------------------------------------------
void wallet2::setup_background_sync(BackgroundSyncType background_sync_type, const epee::wipeable_string &wallet_password, const std::optional<epee::wipeable_string> &background_cache_password)
{
  MDEBUG("Setting background sync to type " << background_sync_type);
  THROW_WALLET_EXCEPTION_IF(m_background_syncing || m_is_background_wallet, error::wallet_internal_error,
      "Can't set background sync type from an existing background cache");
  verify_password_with_cached_key(wallet_password);

  if (background_sync_type != BackgroundSyncOff)
    validate_background_cache_password_usage(background_sync_type, background_cache_password, m_multisig, m_watch_only, key_on_device());

  THROW_WALLET_EXCEPTION_IF(background_sync_type == BackgroundSyncCustomPassword && wallet_password == background_cache_password,
      error::background_custom_password_same_as_wallet_password);

  if (m_background_sync_type == background_sync_type && background_sync_type != BackgroundSyncCustomPassword)
    return; // No need to make any changes

  if (!m_wallet_file.empty())
  {
    // Delete existing background files if they already exist
    const std::string old_background_wallet_file = make_background_wallet_file_name(m_wallet_file.string());
    const std::string old_background_keys_file = make_background_keys_file_name(m_wallet_file.string());
    const std::string old_background_address_file = old_background_wallet_file + ".address.txt";

    // Make sure no other program is using the background wallet
    THROW_WALLET_EXCEPTION_IF(!lock_background_keys_file(old_background_keys_file),
        error::background_wallet_already_open, old_background_wallet_file);

    if (fs::exists(old_background_wallet_file))
      if (!fs::remove(old_background_wallet_file))
        LOG_ERROR("Error deleting background wallet file: " << old_background_wallet_file);

    if (fs::exists(old_background_keys_file))
      if (!fs::remove(old_background_keys_file))
        LOG_ERROR("Error deleting background keys file: " << old_background_keys_file);

    if (fs::exists(old_background_address_file))
      if (!fs::remove(old_background_address_file))
        LOG_ERROR("Error deleting background address file: " << old_background_address_file);
  }

  m_background_sync_type = background_sync_type;
  m_custom_background_key = std::nullopt;

  // Write the new files
  switch (background_sync_type)
  {
    case BackgroundSyncOff:
    case BackgroundSyncReusePassword: rewrite(m_wallet_file, wallet_password); break;
    case BackgroundSyncCustomPassword: write_background_sync_wallet(wallet_password, background_cache_password.value()); break;
    default: THROW_WALLET_EXCEPTION(error::wallet_internal_error, "unknown background sync type");
  }

  MDEBUG("Done setting background sync type");
}
//----------------------------------------------------------------------------------------------------
/*
  When background syncing, the wallet scans using just the view key, without
  keeping the spend key in decrypted state. When a user returns to the wallet
  and decrypts the spend key, the wallet processes the background synced txs,
  then the wallet picks up scanning normally right where the background sync
  left off.
*/
void wallet2::start_background_sync()
{
  THROW_WALLET_EXCEPTION_IF(m_background_sync_type == BackgroundSyncOff, error::wallet_internal_error,
      "must setup background sync first before using background sync");
  THROW_WALLET_EXCEPTION_IF(m_is_background_wallet, error::wallet_internal_error,
      "Can't start background syncing from a background wallet (it is always background syncing)");

  MDEBUG("Starting background sync");

  if (m_background_syncing)
  {
    MDEBUG("Already background syncing");
    return;
  }

  if (m_background_sync_type == BackgroundSyncCustomPassword && !m_wallet_file.empty())
  {
    // Save the current state of the wallet cache. Only necessary when using a
    // custom background password which uses distinct background wallet to sync.
    // When reusing wallet password to sync we reuse the main wallet cache.
    store();

    // Wipe user data from the background wallet cache not needed to sync.
    // Only wipe user data from background cache if wallet cache is stored
    // on disk; otherwise we could lose the data.
    clear_user_data();

    // Wipe m_cache_key since it can be used to decrypt main wallet cache
    m_cache_key.scrub();
  }

  reset_background_sync_data(m_background_sync_data);
  m_background_syncing = true;

  // Wipe the spend key from memory
  m_account.forget_spend_key();

  MDEBUG("Background sync started at height " << m_background_sync_data.start_height);
}
//----------------------------------------------------------------------------------------------------
void wallet2::stop_background_sync(const epee::wipeable_string &wallet_password, const crypto::secret_key &spend_secret_key)
{
  MDEBUG("Stopping background sync");

  // Verify provided password and spend secret key. If no spend secret key is
  // provided, recover it from the wallet keys file
  crypto::secret_key recovered_spend_key = crypto::null_skey;
  if (!m_wallet_file.empty())
  {
    THROW_WALLET_EXCEPTION_IF(!verify_password(wallet_password, recovered_spend_key), error::invalid_password);
  }
  else
  {
    verify_password_with_cached_key(wallet_password);
  }

  if (spend_secret_key != crypto::null_skey)
  {
    THROW_WALLET_EXCEPTION_IF(!m_wallet_file.empty() && spend_secret_key != recovered_spend_key,
        error::invalid_spend_key);
    MDEBUG("Setting spend secret key with the provided key");
    recovered_spend_key = spend_secret_key;
  }

  // Verify private spend key derives to wallet's public spend key
  const auto verify_spend_key = [this](crypto::secret_key &recovered_spend_key) -> bool
  {
    crypto::public_key spend_public_key;
    return recovered_spend_key != crypto::null_skey &&
        crypto::secret_key_to_public_key(recovered_spend_key, spend_public_key) &&
        m_account.get_keys().m_account_address.m_spend_public_key == spend_public_key;
  };
  THROW_WALLET_EXCEPTION_IF(!verify_spend_key(recovered_spend_key), error::invalid_spend_key);

  THROW_WALLET_EXCEPTION_IF(m_background_sync_type == BackgroundSyncOff, error::wallet_internal_error,
      "must setup background sync first before using background sync");
  THROW_WALLET_EXCEPTION_IF(m_is_background_wallet, error::wallet_internal_error,
      "Can't stop background syncing from a background wallet");

  if (!m_background_syncing)
    return;

  // Copy background cache, we're about to overwrite it
  const background_sync_data_t background_sync_data = m_background_sync_data;
  const hashchain background_synced_chain = m_blockchain;
  const uint64_t last_block_reward = m_last_block_reward;

  if (m_background_sync_type == BackgroundSyncCustomPassword && !m_wallet_file.empty())
  {
    // Reload the wallet from disk
    load(m_wallet_file, wallet_password);
    THROW_WALLET_EXCEPTION_IF(!verify_spend_key(recovered_spend_key), error::invalid_spend_key);
  }
  m_background_syncing = false;

  // Set the plaintext spend key
  m_account.set_spend_key(recovered_spend_key);

  // Encrypt the spend key when done if needed
  epee::misc_utils::auto_scope_leave_caller keys_reencryptor;
  if (m_ask_password == AskPasswordToDecrypt && !m_unattended && !m_watch_only)
    keys_reencryptor = epee::misc_utils::create_scope_leave_handler_shared([&, this]{encrypt_keys(wallet_password);});

  // Now we can use the decrypted spend key to process background cache
  process_background_cache(background_sync_data, background_synced_chain, last_block_reward);

  // Reset the background cache after processing
  reset_background_sync_data(m_background_sync_data);

  MDEBUG("Background sync stopped");
}
//----------------------------------------------------------------------------------------------------
wallet2::payment_container wallet2::export_payments() const
{
  payment_container payments;
  for (auto const &p : m_payments)
  {
    payments.emplace(p);
  }
  return payments;
}
void wallet2::import_payments(const payment_container &payments)
{
  m_payments.clear();
  for (auto const &p : payments)
  {
    m_payments.emplace(p);
  }
}
void wallet2::import_payments_out(const std::list<std::pair<crypto::hash,wallet2::confirmed_transfer_details>> &confirmed_payments)
{
  m_confirmed_txs.clear();
  for (auto const &p : confirmed_payments)
  {
    m_confirmed_txs.emplace(p);
  }
}

std::tuple<size_t,crypto::hash,std::vector<crypto::hash>> wallet2::export_blockchain() const
{
  std::tuple<size_t, crypto::hash, std::vector<crypto::hash>> bc;
  auto& [offset, genesis_hash, hashes] = bc;
  offset = m_blockchain.offset();
  genesis_hash = m_blockchain.empty() ? crypto::null_hash: m_blockchain.genesis();
  for (size_t n = m_blockchain.offset(); n < m_blockchain.size(); ++n)
    hashes.push_back(m_blockchain[n]);
  return bc;
}

void wallet2::import_blockchain(const std::tuple<size_t, crypto::hash, std::vector<crypto::hash>> &bc)
{
  m_blockchain.clear();
  const auto& [offset,genesis_h,hashes] = bc;
  if (offset)
  {
    for (size_t n = offset; n > 0; --n)
      m_blockchain.push_back(genesis_h);
    m_blockchain.trim(offset);
  }
  for (auto const &b : hashes)
  {
    m_blockchain.push_back(b);
  }
  cryptonote::block genesis;
  generate_genesis(genesis);
  crypto::hash genesis_hash = get_block_hash(genesis);
  check_genesis(genesis_hash);
  m_last_block_reward = cryptonote::get_outs_money_amount(genesis.miner_tx);
  m_cached_height = m_blockchain.size();
}
//----------------------------------------------------------------------------------------------------
std::pair<size_t, std::vector<tools::wallet2::transfer_details>> wallet2::export_outputs(bool all) const
{
  PERF_TIMER(export_outputs);
  std::vector<tools::wallet2::transfer_details> outs;

  size_t offset = 0;
  if (!all)
    while (offset < m_transfers.size() && (m_transfers[offset].m_key_image_known && !m_transfers[offset].m_key_image_request))
      ++offset;

  outs.reserve(m_transfers.size() - offset);
  for (size_t n = offset; n < m_transfers.size(); ++n)
  {
    const transfer_details &td = m_transfers[n];

    outs.push_back(td);
  }

  return std::make_pair(offset, outs);
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::export_outputs_to_str(bool all) const
{
  PERF_TIMER(export_outputs_to_str);

  std::stringstream oss;
  boost::archive::portable_binary_oarchive ar(oss);
  const auto& outputs = export_outputs(all);
  ar << outputs;

  const cryptonote::account_public_address &keys = get_account().get_keys().m_account_address;
  std::string header;
  header += tools::view_guts(keys.m_spend_public_key);
  header += tools::view_guts(keys.m_view_public_key);
  header += oss.str();
  PERF_TIMER(export_outputs_encryption);
  std::string ciphertext{OUTPUT_EXPORT_FILE_MAGIC};
  ciphertext += encrypt_with_view_secret_key(header);
  return ciphertext;
}
//----------------------------------------------------------------------------------------------------
void wallet2::check_imported_output_asset(const transfer_details& td, size_t index) const
{
  const std::string at = " at index " + std::to_string(index);
  THROW_WALLET_EXCEPTION_IF(td.m_tx.vout.empty(), error::wallet_internal_error, "tx with no outputs" + at);
  THROW_WALLET_EXCEPTION_IF(td.m_internal_output_index >= td.m_tx.vout.size(), error::wallet_internal_error,
      "tx output index out of bounds" + at);

  const auto& target = td.m_tx.vout[td.m_internal_output_index].target;
  if (!std::holds_alternative<cryptonote::tx_out_zyphora>(target))
  {
    THROW_WALLET_EXCEPTION_IF(td.m_token_id != crypto::null_tid, error::wallet_internal_error,
        "Imported output is labelled as a token but is not a token output" + at);
    return;
  }

  // The token id, its blinding mask, the amount and the amount mask all derive
  // from the shared secret between the tx public key and our view key, so they
  // are recomputed here and never taken from the exporting wallet: it may be
  // compromised, and what it reports is what the signer is later shown.
  const auto& zout = var::get<cryptonote::tx_out_zyphora>(target);
  hw::device& hwdev = m_account.get_device();
  const cryptonote::account_keys& keys = m_account.get_keys();

  crypto::public_key tx_pub_key;
  if (!try_get_tx_pub_key_using_td(td, tx_pub_key))
    tx_pub_key = get_tx_pub_key_from_received_outs(td);

  crypto::key_derivation derivation;
  THROW_WALLET_EXCEPTION_IF(!hwdev.generate_key_derivation(tx_pub_key, keys.m_view_secret_key, derivation),
      error::wallet_internal_error, "Failed to generate key derivation for imported token output" + at);
  std::vector<crypto::key_derivation> additional_derivations;
  for (const auto& additional : get_additional_tx_pub_keys_from_extra(td.m_tx))
  {
    crypto::key_derivation d;
    if (hwdev.generate_key_derivation(additional, keys.m_view_secret_key, d))
      additional_derivations.push_back(d);
  }
  if (additional_derivations.size() != td.m_tx.vout.size())
    additional_derivations.clear(); // not one per output: unusable

  const auto received = is_out_to_acc_precomp(m_subaddresses, zout.stealth_address, derivation, additional_derivations,
      td.m_internal_output_index, hwdev);
  THROW_WALLET_EXCEPTION_IF(!received, error::wallet_internal_error,
      "Imported token output does not belong to this wallet" + at);

  uint64_t amount = 0;
  crypto::token_id token_id{};
  rct::key amount_mask{}, token_mask{};
  THROW_WALLET_EXCEPTION_IF(!cryptonote::decode_zyphora_output(keys, zout, received->derivation, td.m_internal_output_index,
          amount, token_id, amount_mask, token_mask),
      error::wallet_internal_error, "Imported token output does not decode with this wallet's keys" + at);

  THROW_WALLET_EXCEPTION_IF(token_id == crypto::null_tid || td.m_token_id != token_id, error::wallet_internal_error,
      "Imported token output has a wrong token id" + at);
  THROW_WALLET_EXCEPTION_IF(td.m_token_mask != token_mask, error::wallet_internal_error,
      "Imported token output has a wrong token mask" + at);
  THROW_WALLET_EXCEPTION_IF(td.m_amount != amount, error::wallet_internal_error,
      "Imported token output has a wrong amount" + at);
  THROW_WALLET_EXCEPTION_IF(td.m_mask != amount_mask, error::wallet_internal_error,
      "Imported token output has a wrong amount mask" + at);
}
//----------------------------------------------------------------------------------------------------
size_t wallet2::import_outputs(const std::pair<size_t, std::vector<tools::wallet2::transfer_details>> &outputs)
{
  PERF_TIMER(import_outputs);

  // Check every record before any of them is stored, so a file with one bad
  // record changes nothing.
  for (size_t i = 0; i < outputs.second.size(); ++i)
    check_imported_output_asset(outputs.second[i], i + outputs.first);

  THROW_WALLET_EXCEPTION_IF(outputs.first > m_transfers.size(), error::wallet_internal_error,
      "Imported outputs omit more outputs that we know of");

  const size_t offset = outputs.first;
  const size_t original_size = m_transfers.size();
  m_transfers.resize(offset + outputs.second.size());
  for (size_t i = 0; i < offset; ++i)
    m_transfers[i].m_key_image_request = false;
  for (size_t i = 0; i < outputs.second.size(); ++i)
  {
    transfer_details td = outputs.second[i];

    // skip those we've already imported, or which have different data
    if (i + offset < original_size)
    {
      // compare the data used to create the key image below
      const transfer_details &org_td = m_transfers[i + offset];
      if (org_td.m_key_image_known
              && td.m_txid == org_td.m_txid
              && td.m_key_image == org_td.m_key_image
              && td.m_internal_output_index == org_td.m_internal_output_index
              && get_transaction_prefix_hash(td.m_tx) == get_transaction_prefix_hash(org_td.m_tx)) {

        // copy anyway, since the comparison does not include ancillary fields which may have changed
        m_transfers[i + offset] = std::move(td);
        continue;
      }
    }
    // the hot wallet wouldn't have known about key images (except if we already exported them)
    cryptonote::keypair in_ephemeral;

    THROW_WALLET_EXCEPTION_IF(td.m_tx.vout.empty(), error::wallet_internal_error, "tx with no outputs at index " + std::to_string(i + offset));
    THROW_WALLET_EXCEPTION_IF(td.m_internal_output_index >= td.m_tx.vout.size(), error::wallet_internal_error, "tx output index out of bounds");
    crypto::public_key tx_pub_key;
    if (!try_get_tx_pub_key_using_td(td, tx_pub_key))
    {
      // TODO(doyle): TODO(beldex): Fallback to old get tx pub key method for
      // incase for now. But we need to go find out why we can't just use
      // td.m_pk_index for everything? If we were able to decode the output
      // using that, why not use it for everthing?
      tx_pub_key = get_tx_pub_key_from_received_outs(td);
    }
    const std::vector<crypto::public_key> additional_tx_pub_keys = get_additional_tx_pub_keys_from_extra(td.m_tx);

    THROW_WALLET_EXCEPTION_IF(!std::holds_alternative<cryptonote::txout_to_key>(td.m_tx.vout[td.m_internal_output_index].target) &&
                              !std::holds_alternative<cryptonote::tx_out_zyphora>(td.m_tx.vout[td.m_internal_output_index].target),
        error::wallet_internal_error, "Unsupported output type");
    
    crypto::public_key out_key;
    if (std::holds_alternative<cryptonote::txout_to_key>(td.m_tx.vout[td.m_internal_output_index].target))
      out_key = var::get<cryptonote::txout_to_key>(td.m_tx.vout[td.m_internal_output_index].target).key;
    else
      out_key = var::get<cryptonote::tx_out_zyphora>(td.m_tx.vout[td.m_internal_output_index].target).stealth_address;
    bool r = cryptonote::generate_key_image_helper(m_account.get_keys(), m_subaddresses, out_key, tx_pub_key, additional_tx_pub_keys, td.m_internal_output_index, in_ephemeral, td.m_key_image, m_account.get_device());
    THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key image");
    if (should_expand(td.m_subaddr_index))
      expand_subaddresses(td.m_subaddr_index);
    td.m_key_image_known = true;
    td.m_key_image_request = true;
    td.m_key_image_partial = false;
    THROW_WALLET_EXCEPTION_IF(in_ephemeral.pub != out_key,
        error::wallet_internal_error, "key_image generated ephemeral public key not matched with output_key at index " + std::to_string(i + offset));

    m_key_images[td.m_key_image] = i + offset;
    m_pub_keys[td.get_public_key()] = i + offset;
    m_transfers[i + offset] = std::move(td);
  }

  return m_transfers.size();
}
//----------------------------------------------------------------------------------------------------
size_t wallet2::import_outputs_from_str(std::string data)
{
  PERF_TIMER(import_outputs_from_str);
  if (!tools::starts_with(data, OUTPUT_EXPORT_FILE_MAGIC))
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string("Bad magic from outputs"));
  }

  try
  {
    PERF_TIMER(import_outputs_decrypt);
    data = decrypt_with_view_secret_key(std::string_view{data}.substr(OUTPUT_EXPORT_FILE_MAGIC.size())).view();
  }
  catch (const std::exception &e)
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string("Failed to decrypt outputs: ") + e.what());
  }

  const size_t headerlen = 2 * sizeof(crypto::public_key);
  if (data.size() < headerlen)
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string("Bad data size for outputs"));
  }
  const crypto::public_key &public_spend_key = *(const crypto::public_key*)&data[0];
  const crypto::public_key &public_view_key = *(const crypto::public_key*)&data[sizeof(crypto::public_key)];
  const cryptonote::account_public_address &keys = get_account().get_keys().m_account_address;
  if (public_spend_key != keys.m_spend_public_key || public_view_key != keys.m_view_public_key)
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string("Outputs from are for a different account"));
  }

  size_t imported_outputs = 0;
  try
  {
    std::string_view body{data};
    body.remove_prefix(headerlen);
    std::stringstream iss;
    iss << body;
    std::pair<size_t, std::vector<tools::wallet2::transfer_details>> outputs;
    try
    {
      boost::archive::portable_binary_iarchive ar(iss);
      ar >> outputs;
    }
    catch (...)
    {
      iss.str("");
      iss << body;
      boost::archive::binary_iarchive ar(iss);
      ar >> outputs;
    }

    imported_outputs = import_outputs(outputs);
  }
  catch (const std::exception &e)
  {
    THROW_WALLET_EXCEPTION(error::wallet_internal_error, std::string("Failed to import outputs") + e.what());
  }

  return imported_outputs;
}
//----------------------------------------------------------------------------------------------------
crypto::public_key wallet2::get_multisig_signer_public_key(const crypto::secret_key &spend_skey) const
{
  crypto::public_key pkey;
  crypto::secret_key_to_public_key(get_multisig_blinded_secret_key(spend_skey), pkey);
  return pkey;
}
//----------------------------------------------------------------------------------------------------
crypto::public_key wallet2::get_multisig_signer_public_key() const
{
  CHECK_AND_ASSERT_THROW_MES(m_multisig, "Wallet is not multisig");
  crypto::public_key signer;
  CHECK_AND_ASSERT_THROW_MES(crypto::secret_key_to_public_key(get_account().get_keys().m_spend_secret_key, signer), "Failed to generate signer public key");
  return signer;
}
//----------------------------------------------------------------------------------------------------
crypto::public_key wallet2::get_multisig_signing_public_key(const crypto::secret_key &msk) const
{
  CHECK_AND_ASSERT_THROW_MES(m_multisig, "Wallet is not multisig");
  crypto::public_key pkey;
  CHECK_AND_ASSERT_THROW_MES(crypto::secret_key_to_public_key(msk, pkey), "Failed to derive public key");
  return pkey;
}
//----------------------------------------------------------------------------------------------------
crypto::public_key wallet2::get_multisig_signing_public_key(size_t idx) const
{
  CHECK_AND_ASSERT_THROW_MES(m_multisig, "Wallet is not multisig");
  CHECK_AND_ASSERT_THROW_MES(idx < get_account().get_multisig_keys().size(), "Multisig signing key index out of range");
  return get_multisig_signing_public_key(get_account().get_multisig_keys()[idx]);
}
//----------------------------------------------------------------------------------------------------
rct::key wallet2::get_multisig_k(size_t idx, const std::unordered_set<rct::key> &used_L)
{
  CHECK_AND_ASSERT_THROW_MES(m_multisig, "Wallet is not multisig");
  CHECK_AND_ASSERT_THROW_MES(idx < m_transfers.size(), "idx out of range");
  auto &ks = m_transfers[idx].m_multisig_k;
  for (auto it = ks.begin(); it != ks.end(); ++it)
  {
    rct::key L;
    rct::scalarmultBase(L, *it);
    if (used_L.find(L) != used_L.end())
    {
      rct::key k = *it;
      memwipe(&*it, sizeof(rct::key));
      ks.erase(it);
      return k;
    }
  }
  THROW_WALLET_EXCEPTION(tools::error::multisig_export_needed);
  return rct::zero();
}
//----------------------------------------------------------------------------------------------------
rct::multisig_kLRki wallet2::get_multisig_kLRki(size_t n, const rct::key &k) const
{
  CHECK_AND_ASSERT_THROW_MES(n < m_transfers.size(), "Bad m_transfers index");
  rct::multisig_kLRki kLRki;
  kLRki.k = k;
  cryptonote::generate_multisig_LR(m_transfers[n].get_public_key(), rct::rct2sk(kLRki.k), (crypto::public_key&)kLRki.L, (crypto::public_key&)kLRki.R);
  kLRki.ki = rct::ki2rct(m_transfers[n].m_key_image);
  return kLRki;
}
//----------------------------------------------------------------------------------------------------
rct::multisig_kLRki wallet2::get_multisig_composite_kLRki(size_t n, const std::unordered_set<crypto::public_key> &ignore_set, std::unordered_set<rct::key> &used_L, std::unordered_set<rct::key> &new_used_L) const
{
  CHECK_AND_ASSERT_THROW_MES(n < m_transfers.size(), "Bad transfer index");

  const transfer_details &td = m_transfers[n];
  rct::multisig_kLRki kLRki = get_multisig_kLRki(n, rct::skGen());

  // pick a L/R pair from every other participant but one
  size_t n_signers_used = 1;
  for (const auto &p: m_transfers[n].m_multisig_info)
  {
    if (ignore_set.find(p.m_signer) != ignore_set.end())
      continue;

    for (const auto &lr: p.m_LR)
    {
      if (used_L.find(lr.m_L) != used_L.end())
        continue;
      used_L.insert(lr.m_L);
      new_used_L.insert(lr.m_L);
      rct::addKeys(kLRki.L, kLRki.L, lr.m_L);
      rct::addKeys(kLRki.R, kLRki.R, lr.m_R);
      ++n_signers_used;
      break;
    }
  }
  CHECK_AND_ASSERT_THROW_MES(n_signers_used >= m_multisig_threshold, "LR not found for enough participants");

  return kLRki;
}
//----------------------------------------------------------------------------------------------------
crypto::key_image wallet2::get_multisig_composite_key_image(size_t n) const
{
  CHECK_AND_ASSERT_THROW_MES(n < m_transfers.size(), "Bad output index");

  const transfer_details &td = m_transfers[n];
  crypto::public_key tx_key;
  if (!try_get_tx_pub_key_using_td(td, tx_key))
  {
    // TODO(doyle): TODO(beldex): Fallback to old get tx pub key method for
    // incase for now. But we need to go find out why we can't just use
    // td.m_pk_index for everything? If we were able to decode the output
    // using that, why not use it for everthing?
    tx_key = get_tx_pub_key_from_received_outs(td);
  }
  const std::vector<crypto::public_key> additional_tx_keys = cryptonote::get_additional_tx_pub_keys_from_extra(td.m_tx);
  crypto::key_image ki;
  std::vector<crypto::key_image> pkis;
  for (const auto &info: td.m_multisig_info)
    for (const auto &pki: info.m_partial_key_images)
      pkis.push_back(pki);
  bool r = cryptonote::generate_multisig_composite_key_image(get_account().get_keys(), m_subaddresses, td.get_public_key(), tx_key, additional_tx_keys, td.m_internal_output_index, pkis, ki);
  THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key image");
  return ki;
}
//----------------------------------------------------------------------------------------------------
cryptonote::blobdata wallet2::export_multisig()
{
  std::vector<wallet::multisig_info> info;

  const crypto::public_key signer = get_multisig_signer_public_key();

  info.resize(m_transfers.size());
  for (size_t n = 0; n < m_transfers.size(); ++n)
  {
    transfer_details &td = m_transfers[n];
    crypto::key_image ki;
    memwipe(td.m_multisig_k.data(), td.m_multisig_k.size() * sizeof(td.m_multisig_k[0]));
    info[n].m_LR.clear();
    info[n].m_partial_key_images.clear();

    for (size_t m = 0; m < get_account().get_multisig_keys().size(); ++m)
    {
      // we want to export the partial key image, not the full one, so we can't use td.m_key_image
      bool r = generate_multisig_key_image(get_account().get_keys(), m, td.get_public_key(), ki);
      CHECK_AND_ASSERT_THROW_MES(r, "Failed to generate key image");
      info[n].m_partial_key_images.push_back(ki);
    }

    // Wallet tries to create as many transactions as many signers combinations. We calculate the maximum number here as follows:
    // if we have 2/4 wallet with signers: A, B, C, D and A is a transaction creator it will need to pick up 1 signer from 3 wallets left.
    // That means counting combinations for excluding 2-of-3 wallets (k = total signers count - threshold, n = total signers count - 1).
    size_t nlr = tools::combinations_count(m_multisig_signers.size() - m_multisig_threshold, m_multisig_signers.size() - 1);
    for (size_t m = 0; m < nlr; ++m)
    {
      td.m_multisig_k.push_back(rct::skGen());
      const rct::multisig_kLRki kLRki = get_multisig_kLRki(n, td.m_multisig_k.back());
      info[n].m_LR.push_back({kLRki.L, kLRki.R});
    }

    info[n].m_signer = signer;
  }

  std::stringstream oss;
  boost::archive::portable_binary_oarchive ar(oss);
  ar << info;

  const cryptonote::account_public_address &keys = get_account().get_keys().m_account_address;
  std::string header;
  header += tools::view_guts(keys.m_spend_public_key);
  header += tools::view_guts(keys.m_view_public_key);
  header += tools::view_guts(signer);
  std::string ciphertext{MULTISIG_EXPORT_FILE_MAGIC};
  ciphertext += encrypt_with_view_secret_key(header + oss.str());
  return ciphertext;
}
//----------------------------------------------------------------------------------------------------
void wallet2::update_multisig_rescan_info(const std::vector<std::vector<rct::key>> &multisig_k, const std::vector<std::vector<wallet::multisig_info>> &info, size_t n)
{
  CHECK_AND_ASSERT_THROW_MES(n < m_transfers.size(), "Bad index in update_multisig_info");
  CHECK_AND_ASSERT_THROW_MES(multisig_k.size() >= m_transfers.size(), "Mismatched sizes of multisig_k and info");

  MDEBUG("update_multisig_rescan_info: updating index " << n);
  transfer_details &td = m_transfers[n];
  td.m_multisig_info.clear();
  for (const auto &pi: info)
  {
    CHECK_AND_ASSERT_THROW_MES(n < pi.size(), "Bad pi size");
    td.m_multisig_info.push_back(pi[n]);
  }
  m_key_images.erase(td.m_key_image);
  td.m_key_image = get_multisig_composite_key_image(n);
  td.m_key_image_known = true;
  td.m_key_image_request = false;
  td.m_key_image_partial = false;
  td.m_multisig_k = multisig_k[n];
  m_key_images[td.m_key_image] = n;
}
//----------------------------------------------------------------------------------------------------
size_t wallet2::import_multisig(std::vector<cryptonote::blobdata> blobs)
{
  CHECK_AND_ASSERT_THROW_MES(m_multisig, "Wallet is not multisig");

  std::vector<std::vector<wallet::multisig_info>> info;
  std::unordered_set<crypto::public_key> seen;
  for (cryptonote::blobdata &data: blobs)
  {
    THROW_WALLET_EXCEPTION_IF(!tools::starts_with(data, MULTISIG_EXPORT_FILE_MAGIC),
        error::wallet_internal_error, "Bad multisig info file magic in ");

    data = decrypt_with_view_secret_key(std::string_view{data}.substr(MULTISIG_EXPORT_FILE_MAGIC.size())).view();

    const size_t headerlen = 3 * sizeof(crypto::public_key);
    THROW_WALLET_EXCEPTION_IF(data.size() < headerlen, error::wallet_internal_error, "Bad data size");

    const crypto::public_key &public_spend_key = *(const crypto::public_key*)&data[0];
    const crypto::public_key &public_view_key = *(const crypto::public_key*)&data[sizeof(crypto::public_key)];
    const crypto::public_key &signer = *(const crypto::public_key*)&data[2*sizeof(crypto::public_key)];
    const cryptonote::account_public_address &keys = get_account().get_keys().m_account_address;
    THROW_WALLET_EXCEPTION_IF(public_spend_key != keys.m_spend_public_key || public_view_key != keys.m_view_public_key,
        error::wallet_internal_error, "Multisig info is for a different account");
    if (get_multisig_signer_public_key() == signer)
    {
      MINFO("Multisig info from this wallet ignored");
      continue;
    }
    if (seen.find(signer) != seen.end())
    {
      MINFO("Duplicate multisig info ignored");
      continue;
    }
    seen.insert(signer);

    std::string_view body{data};
    body.remove_prefix(headerlen);
    std::stringstream iss;
    iss << body;
    std::vector<wallet::multisig_info> i;
    boost::archive::portable_binary_iarchive ar(iss);
    ar >> i;
    MINFO(i.size() << " outputs found");
    info.push_back(std::move(i));
  }

  CHECK_AND_ASSERT_THROW_MES(info.size() + 1 <= m_multisig_signers.size() && info.size() + 1 >= m_multisig_threshold, "Wrong number of multisig sources");

  std::vector<std::vector<rct::key>> k;
  BELDEX_DEFER {
    for (auto& kv : k)
      memwipe(kv.data(), kv.size() * sizeof(rct::key));
  };
  k.reserve(m_transfers.size());
  for (const auto &td: m_transfers)
    k.push_back(td.m_multisig_k);

  // how many outputs we're going to update
  size_t n_outputs = m_transfers.size();
  for (const auto &pi: info)
    if (pi.size() < n_outputs)
      n_outputs = pi.size();

  if (n_outputs == 0)
    return 0;

  // check signers are consistent
  for (const auto &pi: info)
  {
    CHECK_AND_ASSERT_THROW_MES(std::find(m_multisig_signers.begin(), m_multisig_signers.end(), pi[0].m_signer) != m_multisig_signers.end(),
        "Signer is not a member of this multisig wallet");
    for (size_t n = 1; n < n_outputs; ++n)
      CHECK_AND_ASSERT_THROW_MES(pi[n].m_signer == pi[0].m_signer, "Mismatched signers in imported multisig info");
  }

  // trim data we don't have info for from all participants
  for (auto &pi: info)
    pi.resize(n_outputs);

  // sort by signer
  if (!info.empty() && !info.front().empty())
  {
    std::sort(info.begin(), info.end(), [](const auto& a, const auto& b) { return a[0].m_signer < b[0].m_signer; });
  }

  // first pass to determine where to detach the blockchain
  for (size_t n = 0; n < n_outputs; ++n)
  {
    const transfer_details &td = m_transfers[n];
    if (!td.m_key_image_partial)
      continue;
    MINFO("Multisig info importing from block height " << td.m_block_height);
    handle_reorg(td.m_block_height);
    break;
  }

  for (size_t n = 0; n < n_outputs && n < m_transfers.size(); ++n)
  {
    update_multisig_rescan_info(k, info, n);
  }

  m_multisig_rescan_k = &k;
  m_multisig_rescan_info = &info;
  try
  {

    refresh(false);
  }
  catch (...)
  {
    m_multisig_rescan_info = NULL;
    m_multisig_rescan_k = NULL;
    throw;
  }
  m_multisig_rescan_info = NULL;
  m_multisig_rescan_k = NULL;

  return n_outputs;
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::encrypt(std::string_view plaintext, const crypto::secret_key &skey, bool authenticated) const
{
  crypto::chacha_key key;
  crypto::generate_chacha_key(&skey, sizeof(skey), key, m_kdf_rounds);
  std::string ciphertext;
  crypto::chacha_iv iv = crypto::rand<crypto::chacha_iv>();
  ciphertext.resize(plaintext.size() + sizeof(iv) + (authenticated ? sizeof(crypto::signature) : 0));
  crypto::chacha20(plaintext.data(), plaintext.size(), key, iv, &ciphertext[sizeof(iv)]);
  memcpy(&ciphertext[0], &iv, sizeof(iv));
  if (authenticated)
  {
    crypto::hash hash;
    crypto::cn_fast_hash(ciphertext.data(), ciphertext.size() - sizeof(signature), hash);
    crypto::public_key pkey;
    crypto::secret_key_to_public_key(skey, pkey);
    crypto::signature &signature = *(crypto::signature*)&ciphertext[ciphertext.size() - sizeof(crypto::signature)];
    crypto::generate_signature(hash, pkey, skey, signature);
  }
  return ciphertext;
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::encrypt(const epee::span<char> &plaintext, const crypto::secret_key &skey, bool authenticated) const
{
  return encrypt(std::string_view{plaintext.data(), plaintext.size()}, skey, authenticated);
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::encrypt_with_view_secret_key(std::string_view plaintext, bool authenticated) const
{
  return encrypt(plaintext, get_account().get_keys().m_view_secret_key, authenticated);
}
//----------------------------------------------------------------------------------------------------
epee::wipeable_string wallet2::decrypt(std::string_view ciphertext, const crypto::secret_key &skey, bool authenticated) const
{
  const size_t prefix_size = sizeof(chacha_iv) + (authenticated ? sizeof(crypto::signature) : 0);
  THROW_WALLET_EXCEPTION_IF(ciphertext.size() < prefix_size,
    error::wallet_internal_error, "Unexpected ciphertext size");

  crypto::chacha_key key;
  crypto::generate_chacha_key(&skey, sizeof(skey), key, m_kdf_rounds);
  const crypto::chacha_iv &iv = *(const crypto::chacha_iv*)&ciphertext[0];
  if (authenticated)
  {
    crypto::hash hash;
    crypto::cn_fast_hash(ciphertext.data(), ciphertext.size() - sizeof(signature), hash);
    crypto::public_key pkey;
    crypto::secret_key_to_public_key(skey, pkey);
    const crypto::signature &signature = *(const crypto::signature*)&ciphertext[ciphertext.size() - sizeof(crypto::signature)];
    THROW_WALLET_EXCEPTION_IF(!crypto::check_signature(hash, pkey, signature),
      error::wallet_internal_error, "Failed to authenticate ciphertext");
  }
  epee::wipeable_string buffer;
  buffer.resize(ciphertext.size() - prefix_size);
  crypto::chacha20(ciphertext.data() + sizeof(iv), ciphertext.size() - prefix_size, key, iv, buffer.data());
  return buffer;
}
//----------------------------------------------------------------------------------------------------
epee::wipeable_string wallet2::decrypt_with_view_secret_key(std::string_view ciphertext, bool authenticated) const
{
  return decrypt(ciphertext, get_account().get_keys().m_view_secret_key, authenticated);
}

static constexpr auto uri_prefix = "beldex:"sv;

//----------------------------------------------------------------------------------------------------
std::string wallet2::make_uri(const std::string &address, const std::string &payment_id, uint64_t amount, const std::string &tx_description, const std::string &recipient_name, std::string &error) const
{
  cryptonote::address_parse_info info;
  if(!get_account_address_from_str(info, nettype(), address))
  {
    error = std::string("wrong address: ") + address;
    return std::string();
  }

  // we want only one payment id
  if (info.has_payment_id && !payment_id.empty())
  {
    error = "A single payment id is allowed";
    return std::string();
  }

  if (!payment_id.empty())
  {
    crypto::hash pid;
    if (!wallet2::parse_payment_id(payment_id, pid))
    {
      error = "Invalid payment id";
      return std::string();
    }
  }

  cpr::CurlHolder curl;
  cpr::Parameters params;

  if (!payment_id.empty())
    params.Add({"tx_payment_id", payment_id});

  if (amount > 0) // URI encoded amount is in decimal units, not atomic units
    params.Add({"tx_amount", cryptonote::print_money(amount)});

  if (!recipient_name.empty())
    params.Add({"recipient_name", recipient_name});

  if (!tx_description.empty())
    params.Add({"tx_description", tx_description});

  std::string uri{uri_prefix};
  uri += address;
  if (auto content = params.GetContent(curl); !content.empty()) {
    uri += '?';
    uri += std::move(content);
  }
  return uri;
}

namespace {

std::string uri_decode(std::string_view encoded)
{
  std::string decoded;
  for (auto it = encoded.begin(); it != encoded.end(); )
  {
    if (*it == '%' && encoded.end() - it >= 3 && oxenc::is_hex(it + 1, it + 3))
    {
      decoded += oxenc::from_hex(it + 1, it + 3);
      it += 3;
    }
    else
      decoded += *it++;
  }
  return decoded;
}

}

//----------------------------------------------------------------------------------------------------
bool wallet2::parse_uri(std::string_view uri, std::string &address, std::string &payment_id, uint64_t &amount, std::string &tx_description, std::string &recipient_name, std::vector<std::string> &unknown_parameters, std::string &error)
{
  if (!tools::starts_with(uri, uri_prefix))
  {
    error = "URI has wrong scheme (expected \"" ;
    error += uri_prefix;
    error += "\"): ";
    error += uri;
    return false;
  }
  uri.remove_prefix(uri_prefix.size());
  auto query_begins = uri.find('?');
  address = uri.substr(0, query_begins);

  cryptonote::address_parse_info info;
  if(!get_account_address_from_str(info, nettype(), address))
  {
    error = "URI has invalid address: "s + address;
    return false;
  }
  if (query_begins == std::string::npos || query_begins == uri.size() - 1)
  {
    return true;
  }
  uri.remove_prefix(query_begins + 1);

  std::unordered_set<std::string> have_arg;
  for (const auto &arg: tools::split(uri, "&"sv))
  {
    auto raw_kv = tools::split(arg, "="sv);
    if (raw_kv.size() != 2)
    {
      error = "URI has invalid parameter (expected key=val): "s;
      error += arg;
      return false;
    }
    std::string key = uri_decode(raw_kv[0]);
    if (!have_arg.insert(key).second)
    {
      error = "URI has more than one instance of " + key;
      return false;
    }
    std::string value = uri_decode(raw_kv[1]);

    if (key == "tx_amount"sv)
    {
      amount = 0;
      if (!cryptonote::parse_amount(amount, value))
      {
        error = "URI has invalid amount: " + value;
        return false;
      }
    }
    else if (key == "tx_payment_id"sv)
    {
      if (info.has_payment_id)
      {
        error = "URI cannot use both an integrated address and an explicit payment id";
        return false;
      }
      crypto::hash hash;
      if (!wallet2::parse_payment_id(value, hash))
      {
        error = "Invalid payment id: " + value;
        return false;
      }
      payment_id = std::move(value);
    }
    else if (key == "recipient_name"sv)
      recipient_name = std::move(value);
    else if (key == "tx_description"sv)
      tx_description = std::move(value);
    else
      unknown_parameters.emplace_back(arg);
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_blockchain_height_by_date(uint16_t year, uint8_t month, uint8_t day)
{
  rpc::version_t version;
  if (!check_connection(&version))
  {
    throw std::runtime_error("failed to connect to daemon: " + get_daemon_address());
  }
  if (version < rpc::version_t{1, 6})
  {
    throw std::runtime_error("this function requires RPC version 1.6 or higher");
  }
  std::tm date = { 0, 0, 0, 0, 0, 0, 0, 0 };
  date.tm_year = year - 1900;
  date.tm_mon  = month - 1;
  date.tm_mday = day;
  if (date.tm_mon < 0 || 11 < date.tm_mon || date.tm_mday < 1 || 31 < date.tm_mday)
  {
    throw std::runtime_error("month or day out of range");
  }
  uint64_t timestamp_target = std::mktime(&date);
  std::string err;
  uint64_t height_min = 0;
  uint64_t height_max = get_daemon_blockchain_height(err) - 1;
  if (!err.empty())
  {
    throw std::runtime_error("failed to get blockchain height");
  }
  while (true)
  {
    rpc::GET_BLOCKS_BY_HEIGHT_BIN::request req{};
    rpc::GET_BLOCKS_BY_HEIGHT_BIN::response res{};
    uint64_t height_mid = (height_min + height_max) / 2;
    req.heights =
    {
      height_min,
      height_mid,
      height_max
    };
    bool r = invoke_http<rpc::GET_BLOCKS_BY_HEIGHT_BIN>(req, res);
    if (!r || res.status != rpc::STATUS_OK)
    {
      std::ostringstream oss;
      oss << "failed to get blocks by heights: ";
      for (auto height : req.heights)
        oss << height << ' ';
      oss << std::endl << "reason: ";
      if (!r)
        oss << "possibly lost connection to daemon";
      else if (res.status == rpc::STATUS_BUSY)
        oss << "daemon is busy";
      else
        oss << get_rpc_status(res.status);
      throw std::runtime_error(oss.str());
    }
    cryptonote::block blk_min, blk_mid, blk_max;
    if (res.blocks.size() < 3) throw std::runtime_error("Not enough blocks returned from daemon");
    if (!parse_and_validate_block_from_blob(res.blocks[0].block, blk_min)) throw std::runtime_error("failed to parse blob at height " + std::to_string(height_min));
    if (!parse_and_validate_block_from_blob(res.blocks[1].block, blk_mid)) throw std::runtime_error("failed to parse blob at height " + std::to_string(height_mid));
    if (!parse_and_validate_block_from_blob(res.blocks[2].block, blk_max)) throw std::runtime_error("failed to parse blob at height " + std::to_string(height_max));
    uint64_t timestamp_min = blk_min.timestamp;
    uint64_t timestamp_mid = blk_mid.timestamp;
    uint64_t timestamp_max = blk_max.timestamp;
    if (!(timestamp_min <= timestamp_mid && timestamp_mid <= timestamp_max))
    {
      // the timestamps are not in the chronological order.
      // assuming they're sufficiently close to each other, simply return the smallest height
      return std::min({height_min, height_mid, height_max});
    }
    if (timestamp_target > timestamp_max)
    {
      throw std::runtime_error("specified date is in the future");
    }
    if (timestamp_target <= timestamp_min + 2 * 24 * 60 * 60)   // two days of "buffer" period
    {
      return height_min;
    }
    if (timestamp_target <= timestamp_mid)
      height_max = height_mid;
    else
      height_min = height_mid;
    if (height_max - height_min <= 2 * 24 * 30)        // don't divide the height range finer than two days
    {
      return height_min;
    }
  }
}
//----------------------------------------------------------------------------------------------------
bool wallet2::is_synced(uint64_t grace_blocks) const
{
  uint64_t height;
  if (!m_node_rpc_proxy.get_height(height))
    return false;
  return get_blockchain_current_height() + grace_blocks >= height;
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_segregation_fork_height() const
{
  if (m_nettype == network_type::MAINNET && m_segregation_height > 0)
    return m_segregation_height;
  return SEGREGATION_FORK_HEIGHT;
}
//----------------------------------------------------------------------------------------------------
void wallet2::generate_genesis(cryptonote::block& b) const {
  cryptonote::generate_genesis_block(b, m_nettype);
}
//----------------------------------------------------------------------------------------------------
bool wallet2::contains_address(const cryptonote::account_public_address& address) const {
  size_t accounts = get_num_subaddress_accounts() + m_subaddress_lookahead_major;
  for (uint32_t i = 0; i < accounts; i++) {
    size_t subaddresses = get_num_subaddresses(i) + m_subaddress_lookahead_minor;
    for (uint32_t j = 0; j < subaddresses; j++)
      if (get_subaddress({i, j}) == address)
        return true;
  }
  return false;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::contains_key_image(const crypto::key_image& key_image) const {
  const auto &key_image_it = m_key_images.find(key_image);
  bool result = (key_image_it != m_key_images.end());
  return result;
}
//----------------------------------------------------------------------------------------------------
bool wallet2::generate_signature_for_request_stake_unlock(const crypto::key_image& key_image, crypto::signature& signature) const
{
  auto key_image_it = m_key_images.find(key_image);
  if (key_image_it == m_key_images.end())
    return false;

  const auto& td = m_transfers[key_image_it->second];

  // get ephemeral public key
  const auto& target = td.m_tx.vout[td.m_internal_output_index].target;
  THROW_WALLET_EXCEPTION_IF(!std::holds_alternative<txout_to_key>(target), error::wallet_internal_error, "Output is not txout_to_key");
  const auto& pkey = var::get<cryptonote::txout_to_key>(target).key;

  crypto::public_key tx_pub_key;
  if (!try_get_tx_pub_key_using_td(td, tx_pub_key))
  {
    // TODO(doyle): TODO(beldex): Fallback to old get tx pub key method for
    // incase for now. But we need to go find out why we can't just use
    // td.m_pk_index for everything? If we were able to decode the output
    // using that, why not use it for everthing?
    tx_pub_key = get_tx_pub_key_from_received_outs(td);
  }

  // generate ephemeral secret key
  auto& hwdev = m_account.get_device();
  cryptonote::keypair in_ephemeral;
  crypto::key_image ki;
  bool r = cryptonote::generate_key_image_helper(
      m_account.get_keys(),
      m_subaddresses,
      pkey,
      tx_pub_key,
      get_additional_tx_pub_keys_from_extra(td.m_tx),
      td.m_internal_output_index,
      in_ephemeral,
      ki,
      hwdev);
  THROW_WALLET_EXCEPTION_IF(!r, error::wallet_internal_error, "Failed to generate key image");
  THROW_WALLET_EXCEPTION_IF(td.m_key_image_known && !td.m_key_image_partial && ki != td.m_key_image, error::wallet_internal_error, "key_image generated not matched with cached key image");
  THROW_WALLET_EXCEPTION_IF(in_ephemeral.pub != pkey, error::wallet_internal_error, "key_image generated ephemeral public key not matched with output_key");

  THROW_WALLET_EXCEPTION_IF(
      !hwdev.generate_unlock_signature(in_ephemeral.pub, in_ephemeral.sec, signature),
      error::wallet_internal_error, "Hardware device failed to sign the unlock request");
  return true;
}
//----------------------------------------------------------------------------------------------------
mms::multisig_wallet_state wallet2::get_multisig_wallet_state() const
{
  mms::multisig_wallet_state state;
  state.nettype = m_nettype;
  state.multisig = multisig(&state.multisig_is_ready);
  state.has_multisig_partial_key_images = has_multisig_partial_key_images();
  state.multisig_rounds_passed = m_multisig_rounds_passed;
  state.num_transfer_details = m_transfers.size();
  if (state.multisig)
  {
    THROW_WALLET_EXCEPTION_IF(!m_original_keys_available, error::wallet_internal_error, "MMS use not possible because own original Monero address not available");
    state.address = m_original_address;
    state.view_secret_key = m_original_view_secret_key;
  }
  else
  {
    state.address = m_account.get_keys().m_account_address;
    state.view_secret_key = m_account.get_keys().m_view_secret_key;
  }
  state.mms_file=m_mms_file;
  return state;
}
//----------------------------------------------------------------------------------------------------
wallet_device_callback * wallet2::get_device_callback()
{
  if (!m_device_callback){
    m_device_callback.reset(new wallet_device_callback(this));
  }
  return m_device_callback.get();
}//----------------------------------------------------------------------------------------------------
void wallet2::on_device_button_request(uint64_t code)
{
  if (nullptr != m_callback)
    m_callback->on_device_button_request(code);
}
//----------------------------------------------------------------------------------------------------
void wallet2::on_device_button_pressed()
{
  if (nullptr != m_callback)
    m_callback->on_device_button_pressed();
}
//----------------------------------------------------------------------------------------------------
std::optional<epee::wipeable_string> wallet2::on_device_pin_request()
{
  if (nullptr != m_callback)
    return m_callback->on_device_pin_request();
  return std::nullopt;
}
//----------------------------------------------------------------------------------------------------
std::optional<epee::wipeable_string> wallet2::on_device_passphrase_request(bool& on_device)
{
  if (nullptr != m_callback)
    return m_callback->on_device_passphrase_request(on_device);
  else
    on_device = true;
  return std::nullopt;
}
//----------------------------------------------------------------------------------------------------
void wallet2::on_device_progress(const hw::device_progress& event)
{
  if (nullptr != m_callback)
    m_callback->on_device_progress(event);
}
//----------------------------------------------------------------------------------------------------
std::string wallet2::get_rpc_status(const std::string &s) const
{
  if (m_trusted_daemon)
    return s;
  return "<error>";
}
//----------------------------------------------------------------------------------------------------
void wallet2::hash_m_transfer(const transfer_details & transfer, crypto::hash &hash) const
{
  KECCAK_CTX state;
  keccak_init(&state);
  keccak_update(&state, (const uint8_t *) transfer.m_txid.data, sizeof(transfer.m_txid.data));
  keccak_update(&state, (const uint8_t *) transfer.m_internal_output_index, sizeof(transfer.m_internal_output_index));
  keccak_update(&state, (const uint8_t *) transfer.m_global_output_index, sizeof(transfer.m_global_output_index));
  keccak_update(&state, (const uint8_t *) transfer.m_amount, sizeof(transfer.m_amount));
  keccak_finish(&state, (uint8_t *) hash.data);
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::hash_m_transfers(int64_t transfer_height, crypto::hash &hash) const
{
  CHECK_AND_ASSERT_THROW_MES(transfer_height > (int64_t)m_transfers.size(), "Hash height is greater than number of transfers");

  KECCAK_CTX state;
  crypto::hash tmp_hash{};
  uint64_t current_height = 0;

  keccak_init(&state);
  for(const transfer_details & transfer : m_transfers){
    if (transfer_height >= 0 && current_height >= (uint64_t)transfer_height){
      break;
    }

    hash_m_transfer(transfer, tmp_hash);
    keccak_update(&state, (const uint8_t *) transfer.m_block_height, sizeof(transfer.m_block_height));
    keccak_update(&state, (const uint8_t *) tmp_hash.data, sizeof(tmp_hash.data));
    current_height += 1;
  }

  keccak_finish(&state, (uint8_t *) hash.data);
  return current_height;
}

bool parse_subaddress_indices(std::string_view arg, std::set<uint32_t>& subaddr_indices, std::string *err_msg)
{
  subaddr_indices.clear();

  if (arg.substr(0, 6) != "index="sv)
    return false;
  arg.remove_prefix(6);
  auto subaddr_indices_str = tools::split(arg, ","sv);

  for (const auto& subaddr_index_str : subaddr_indices_str)
  {
    uint32_t subaddr_index;
    if(!tools::parse_int(subaddr_index_str, subaddr_index))
    {
      subaddr_indices.clear();
      if (err_msg) *err_msg = tr("failed to parse index: ") + std::string{subaddr_index_str};
      return false;
    }
    subaddr_indices.insert(subaddr_index);
  }
  return true;
}

bool parse_priority(const std::string& arg, uint32_t& priority)
{
  auto priority_pos = std::find(
    allowed_priority_strings.begin(),
    allowed_priority_strings.end(),
    arg);
  if(priority_pos != allowed_priority_strings.end()) {
    priority = std::distance(allowed_priority_strings.begin(), priority_pos);
    return true;
  }
  return false;
}

//----------------------------------------------------------------------------------------------------
void wallet2::finish_rescan_bc_keep_key_images(uint64_t transfer_height, const crypto::hash &hash)
{
  // Compute hash of m_transfers, if differs there had to be BC reorg.
  crypto::hash new_transfers_hash{};
  hash_m_transfers((int64_t) transfer_height, new_transfers_hash);

  if (new_transfers_hash != hash)
  {
    // Soft-Reset to avoid inconsistency in case of BC reorg.
    clear_soft(false);  // keep_key_images works only with soft reset.
    THROW_WALLET_EXCEPTION_IF(true, error::wallet_internal_error, "Transfers changed during rescan, soft or hard rescan is needed");
  }

  // Restore key images in m_transfers from m_key_images
  for(auto it = m_key_images.begin(); it != m_key_images.end(); it++)
  {
    THROW_WALLET_EXCEPTION_IF(it->second >= m_transfers.size(), error::wallet_internal_error, "Key images cache contains illegal transfer offset");
    m_transfers[it->second].m_key_image = it->first;
    m_transfers[it->second].m_key_image_known = true;
  }
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_bytes_sent() const
{
  return m_http_client.get_bytes_sent() + m_long_poll_client.get_bytes_sent();
}
//----------------------------------------------------------------------------------------------------
uint64_t wallet2::get_bytes_received() const
{
  return m_http_client.get_bytes_received() + m_long_poll_client.get_bytes_received();
}
}

// Copyright (c) 2026, The Beldex Project
//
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

#pragma once

#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

#include "crypto/crypto.h"
#include "crypto/hash.h"

namespace cryptonote::rpc {

/// Which tokens each owner key owns, as of one chain tip.
///
/// The database has no owner index: a token's owner lives in its state, so
/// answering "which tokens does this key own" means loading the state of every
/// token on the chain. Token state only changes when the chain tip changes, so
/// that scan is done once per tip and reused, instead of once per request on a
/// public RPC endpoint.
class token_owner_index
{
public:
  using owner_map = std::unordered_map<crypto::public_key, std::vector<crypto::token_id>>;

  /// Returns the ids owned by `owner` at chain tip `tip`, in the order `scan`
  /// listed them. `scan` is called with an empty owner_map to fill, and only
  /// when no index for `tip` is held. Callers wait for a running scan instead
  /// of starting their own. If `scan` throws, nothing is cached.
  template <typename Scan>
  std::vector<crypto::token_id> owned_by(const crypto::hash& tip, const crypto::public_key& owner, Scan&& scan)
  {
    std::lock_guard lock{m_mutex};
    if (!m_tip || *m_tip != tip)
    {
      owner_map fresh;
      scan(fresh);
      m_owners = std::move(fresh);
      m_tip = tip;
    }
    const auto it = m_owners.find(owner);
    return it == m_owners.end() ? std::vector<crypto::token_id>{} : it->second;
  }

private:
  std::mutex m_mutex;
  std::optional<crypto::hash> m_tip;
  owner_map m_owners;
};

}  // namespace cryptonote::rpc

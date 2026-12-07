// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// wallet2 declares this class a friend so tests can reach its private members.
// It is defined once here so every test file sees the same class.

#pragma once

#include "wallet/wallet2.h"

class wallet_accessor_test
{
public:
  static void check_once(const tools::wallet2& w, const cryptonote::tx_out& o, const crypto::key_derivation& derivation,
      tools::wallet2::tx_scan_info_t& info, bool& already_seen)
  {
    w.check_acc_out_precomp_once(o, derivation, {}, 0, nullptr, info, already_seen);
  }

  static void add_transfer(tools::wallet2& w, const wallet::transfer_details& td)
  {
    w.m_transfers.push_back(td);
  }
};

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>

namespace cryptonote
{
  // Observed only on the connection's Asio strand. Timed-sync traffic is not
  // block progress, and target_height can fall to zero when another peer leaves.
  struct sync_idle_watch
  {
    static constexpr auto timeout = std::chrono::seconds{120};
    std::optional<std::chrono::steady_clock::time_point> since;
    uint64_t height = 0;

    bool observe(std::chrono::steady_clock::time_point now, uint64_t current_height,
                 bool idle)
    {
      if (!idle)
      {
        since.reset();
        return false;
      }
      if (!since || height != current_height || now < *since)
      {
        since = now;
        height = current_height;
        return false;
      }
      return now - *since >= timeout;
    }
  };
}

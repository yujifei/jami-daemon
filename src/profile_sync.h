// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <filesystem>
#include <cstdint>
#include <charconv>
#include <string_view>

namespace jami::profile_sync {

// FILETIME starts in 1601, Android's file clock in 1970. Preserve the
// original edit time when installing a card, including across reconnects.
constexpr uint64_t windowsOffset = 11644473600ULL;

inline uint64_t
modified(const std::filesystem::path& path)
{
    std::error_code ec;
    auto date = std::filesystem::last_write_time(path, ec);
    if (ec)
        return 0;
    using namespace std::chrono;
#ifdef _WIN32
    auto ms = duration_cast<milliseconds>(date.time_since_epoch()).count() - int64_t(windowsOffset * 1000);
#elif defined(__ANDROID__) && defined(_LIBCPP_VERSION)
    auto ms = duration_cast<milliseconds>(date.time_since_epoch()).count();
#else
    auto ms = duration_cast<milliseconds>(decltype(date)::clock::to_sys(date).time_since_epoch()).count();
#endif
    return ms > 0 ? uint64_t(ms) : 0;
}

inline void
stamp(const std::filesystem::path& path, uint64_t ms)
{
    using namespace std::chrono;
    using Clock = std::filesystem::file_time_type::clock;
#ifdef _WIN32
    auto time = Clock::time_point(duration_cast<Clock::duration>(milliseconds(ms + windowsOffset * 1000)));
#elif defined(__ANDROID__) && defined(_LIBCPP_VERSION)
    auto time = Clock::time_point(duration_cast<Clock::duration>(milliseconds(ms)));
#else
    auto time = time_point_cast<Clock::duration>(Clock::from_sys(sys_time<milliseconds>(milliseconds(ms))));
#endif
    std::filesystem::last_write_time(path, time);
}

inline uint64_t
revision(std::string_view channel)
{
    auto read = [&](std::string_view field) -> uint64_t {
        auto pos = channel.find(field);
        if (pos == channel.npos)
            return 0;
        auto s = channel.substr(pos + field.size());
        s = s.substr(0, s.find('&'));
        uint64_t value = 0;
        auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
        return ec == std::errc{} && p == s.data() + s.size() ? value : 0;
    };
    auto ms = read("&modified_ms=");
    if (!ms) {
        auto seconds = read("&modified=");
        if (seconds > windowsOffset)
            seconds -= windowsOffset;
        if (seconds > 4102444800ULL)
            return 0;
        ms = seconds * 1000;
    }
    return ms <= 4102444800000ULL ? ms : 0;
}

} // namespace jami::profile_sync

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_UTIL_HPP
#define IYA_UTIL_HPP

#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace iya {

inline std::string Fmt(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  char stack[2048];
  int n = vsnprintf(stack, sizeof stack, fmt, ap);
  va_end(ap);
  if (n < 0) return {};
  if (static_cast<size_t>(n) < sizeof stack) return std::string(stack);
  std::string out(static_cast<size_t>(n) + 1, '\0');
  va_start(ap, fmt);
  vsnprintf(out.data(), out.size(), fmt, ap);
  va_end(ap);
  out.resize(static_cast<size_t>(n));
  return out;
}

std::string Trim(const std::string &s);
std::string TrimRightSlash(const std::string &s);
bool StartsWith(const std::string &s, const std::string &prefix);
bool Contains(const std::string &s, const std::string &part);
std::string ToLower(std::string s);
std::vector<std::string> Fields(const std::string &s);
bool ContainsString(const std::vector<std::string> &list, const std::string &want);
bool SameText(const std::string &left, const std::string &right);
double NowSec();
std::string HexEncode(const uint8_t *data, size_t n);
std::string RandomToken();
std::string Uuid4();
std::string QueryEscape(const std::string &value);
std::string FormEncode(const std::string &value);
std::string FormBody(const std::vector<std::pair<std::string, std::string>> &fields,
                     const std::vector<std::string> &order);
std::string JoinPath(const std::string &base, const std::string &rel);
std::string ReadFile(const std::string &path);
std::string CodeChallengeS256(const std::string &verifier);

// One fetch in flight: a caller that arrives while another fetch runs waits for
// that fetch and gets its value, or its exception, instead of starting its own.
template <class T>
class SingleFlight {
 public:
  template <class F>
  T Do(F fetch) {
    std::unique_lock<std::mutex> lock(mu_);
    if (busy_) {
      uint64_t round = round_;
      cv_.wait(lock, [&] { return round_ != round; });
      if (err_) std::rethrow_exception(err_);
      return value_;
    }
    busy_ = true;
    lock.unlock();
    T value{};
    std::exception_ptr err;
    try {
      value = fetch();
    } catch (...) {
      err = std::current_exception();
    }
    lock.lock();
    busy_ = false;
    round_++;
    value_ = value;
    err_ = err;
    cv_.notify_all();
    if (err) std::rethrow_exception(err);
    return value;
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  bool busy_ = false;
  uint64_t round_ = 0;
  T value_{};
  std::exception_ptr err_;
};

// One T per key while anyone holds it: a per-session or per-subject lock that
// is dropped when its last holder lets go, so the map does not grow with every
// key ever seen. Hold it with KeyedSlots<T>::Hold.
template <class T>
class KeyedSlots {
 public:
  class Hold {
   public:
    Hold(KeyedSlots &owner, std::string key) : owner_(owner), key_(std::move(key)), slot_(owner_.Acquire(key_)) {}
    ~Hold() { owner_.Release(key_); }
    Hold(const Hold &) = delete;
    Hold &operator=(const Hold &) = delete;
    T &operator*() const { return *slot_; }
    T *operator->() const { return slot_.get(); }

   private:
    KeyedSlots &owner_;
    std::string key_;
    std::shared_ptr<T> slot_;
  };

  size_t size() {
    std::lock_guard<std::mutex> lock(mu_);
    return slots_.size();
  }

 private:
  std::shared_ptr<T> Acquire(const std::string &key) {
    std::lock_guard<std::mutex> lock(mu_);
    auto &entry = slots_[key];
    if (!entry.first) entry.first = std::make_shared<T>();
    entry.second++;
    return entry.first;
  }
  void Release(const std::string &key) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = slots_.find(key);
    if (it != slots_.end() && --it->second.second == 0) slots_.erase(it);
  }

  std::mutex mu_;
  std::map<std::string, std::pair<std::shared_ptr<T>, int>> slots_;
};

}  // namespace iya

#endif

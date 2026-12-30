// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The concurrency suite: several users at once, one-time values, shared
// stores, the Shared Signals receiver, the C API's getters and the demo, each
// with threads released together and run for many rounds. ctest runs each case
// by name (concurrency_*); the Docker test stage also runs them under
// ThreadSanitizer (tests/tsan.sh).

#include "iya/oidc.hpp"
#include "iya_oidc.h"
#include "stub.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <strings.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "http.hpp"
#include "json.hpp"

namespace {

int Fail(const std::string &why) {
  std::fprintf(stderr, "FAIL: %s\n", why.c_str());
  return 1;
}

// Releases every waiting thread at once, round after round.
class Barrier {
 public:
  explicit Barrier(int n) : n_(n) {}
  void Wait() {
    std::unique_lock<std::mutex> lock(mu_);
    int round = round_;
    if (++waiting_ == n_) {
      waiting_ = 0;
      round_++;
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [&] { return round_ != round; });
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  int n_;
  int waiting_ = 0;
  int round_ = 0;
};

// Runs fn(i) on n threads released together, and joins them.
void Together(int n, const std::function<void(int)> &fn) {
  Barrier start(n);
  std::vector<std::thread> threads;
  for (int i = 0; i < n; i++)
    threads.emplace_back([&, i] {
      start.Wait();
      fn(i);
    });
  for (auto &t : threads) t.join();
}

std::string Dec(const std::string &in) {
  std::string out;
  for (size_t n = 0; n < in.size(); n++) {
    if (in[n] == '+') {
      out.push_back(' ');
      continue;
    }
    if (in[n] == '%' && n + 2 < in.size()) {
      out.push_back(static_cast<char>(std::stoi(in.substr(n + 1, 2), nullptr, 16)));
      n += 2;
      continue;
    }
    out.push_back(in[n]);
  }
  return out;
}

std::map<std::string, std::string> QueryOf(const std::string &url) {
  std::map<std::string, std::string> out;
  auto q = url.find('?');
  if (q == std::string::npos) return out;
  std::string s = url.substr(q + 1);
  size_t i = 0;
  while (i < s.size()) {
    auto amp = s.find('&', i);
    std::string part = s.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
    auto eq = part.find('=');
    out[Dec(part.substr(0, eq))] = eq == std::string::npos ? "" : Dec(part.substr(eq + 1));
    if (amp == std::string::npos) break;
    i = amp + 1;
  }
  return out;
}

// The browser's trip to the provider: the callback query for a new transaction.
bool Front(iya::RelyingParty &rp, const std::string &who, iya::Transaction &txn,
           std::map<std::string, std::string> &query) {
  iya::AuthorizeOptions opts;
  opts.login_hint = who;
  txn = rp.Authorize(opts);
  int status = 0;
  char location[8192] = {0};
  if (iya_test_manual(txn.url.c_str(), &status, location, sizeof location) != 0 || !location[0]) return false;
  query = QueryOf(location);
  return true;
}

iya::Login SignIn(iya::RelyingParty &rp, const std::string &who, const std::string &session_id) {
  iya::Transaction txn;
  std::map<std::string, std::string> query;
  if (!Front(rp, who, txn, query)) throw std::runtime_error("the provider did not redirect");
  return rp.Complete(query, txn, session_id);
}

struct Provider {
  iya_test_provider *stub = iya_test_provider_start();
  std::string config;
  explicit Provider(const char *overrides = nullptr) {
    char *raw = iya_test_provider_config(stub, overrides);
    config = raw;
    iya_oidc_string_free(raw);
  }
  ~Provider() { iya_test_provider_free(stub); }
  int Note(const char *name) { return std::atoi(iya_test_provider_note(stub, name)); }
};

struct Transmitter {
  iya_test_tx *tx = iya_test_tx_start();
  ~Transmitter() { iya_test_tx_free(tx); }
  std::string url() { return iya_test_tx_url(tx); }
  void Deliver(const std::string &sub_json) {
    iya_oidc_string_free(iya_test_tx_deliver(tx, iya::EventURI("sessionRevoked"), sub_json.c_str(), nullptr, 0));
  }
  std::string IssSub(const std::string &person) {
    return "{\"format\":\"iss_sub\",\"iss\":\"" + url() + "\",\"sub\":\"" + person + "\"}";
  }
};

std::unique_ptr<iya::SignalsReceiver> Receiver(Transmitter &tx,
                                               std::function<void(const std::vector<std::string> &)> on_end,
                                               int poll_ms = 60000) {
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = poll_ms;
  return iya::SignalsReceiver::New(
      tx.url(), [on_end](const std::vector<std::string> &ids, const iya::SignalEvent &) { on_end(ids); }, opts);
}

// Waits until the receiver's first background poll has been answered.
void AfterFirstPoll(Transmitter &tx) {
  for (int i = 0; i < 200 && iya_test_tx_polls(tx.tx) < 1; i++)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

// ---------------------------------------------------------------------------
// Relying party

// Twelve people sign in at once: each ends with their own session, claims and
// tokens, and one person's sign-out leaves everyone else signed in.
int MultipleUsersSignIn() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.config);
  for (int round = 0; round < 5; round++) {
    const int n = 12;
    std::vector<iya::Login> logins(n);
    std::vector<std::string> errors(n);
    Together(n, [&](int i) {
      try {
        logins[i] = SignIn(*rp, "user-" + std::to_string(i), "S-" + std::to_string(round) + "-" + std::to_string(i));
      } catch (const std::exception &e) {
        errors[i] = e.what();
      }
    });
    std::set<std::string> tokens;
    for (int i = 0; i < n; i++) {
      if (!errors[i].empty()) return Fail("sign-in " + std::to_string(i) + ": " + errors[i]);
      std::string who = "user-" + std::to_string(i);
      if (logins[i].subject != who) return Fail("sign-in " + who + " got subject " + logins[i].subject);
      if (logins[i].email != who + "@example.com") return Fail("sign-in " + who + " got email " + logins[i].email);
      tokens.insert(logins[i].access_token);
    }
    if (static_cast<int>(tokens.size()) != n) return Fail("two sign-ins share an access token");
    // Each session's token belongs to that person, asked from all threads at once.
    std::vector<std::string> seen(n);
    Together(n, [&](int i) {
      try {
        std::string sid = "S-" + std::to_string(round) + "-" + std::to_string(i);
        iya::Access access = rp->SessionAccessToken(sid);
        seen[i] = rp->UserInfoSubject(access.access_token, logins[i].subject);
      } catch (const std::exception &e) {
        seen[i] = std::string("error: ") + e.what();
      }
    });
    for (int i = 0; i < n; i++)
      if (seen[i] != "user-" + std::to_string(i)) return Fail("session " + std::to_string(i) + " answered " + seen[i]);
    // One signs out while the others ask for their tokens.
    std::string gone = "S-" + std::to_string(round) + "-0";
    std::vector<int> ok(n, 0);
    Together(n, [&](int i) {
      if (i == 0) {
        rp->RemoveSession(gone);
        return;
      }
      try {
        ok[i] = rp->SessionAccessToken("S-" + std::to_string(round) + "-" + std::to_string(i)).access_token ==
                logins[i].access_token;
      } catch (const std::exception &) {
      }
    });
    for (int i = 1; i < n; i++)
      if (!ok[i]) return Fail("another person's sign-out ended session " + std::to_string(i));
    try {
      rp->SessionAccessToken(gone);
      return Fail("the signed-out session still has a token");
    } catch (const iya::OidcError &) {
    }
  }
  return 0;
}

// One callback replayed by eight threads at once is accepted once: the code
// and the state are one-time values.
int CallbackAcceptedOnce() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.config);
  for (int round = 0; round < 25; round++) {
    iya::Transaction txn;
    std::map<std::string, std::string> query;
    if (!Front(*rp, "user-1", txn, query)) return Fail("front channel");
    std::atomic<int> accepted{0};
    Together(8, [&](int) {
      try {
        rp->Complete(query, txn);
        accepted++;
      } catch (const std::exception &) {
      }
    });
    if (accepted != 1) return Fail("round " + std::to_string(round) + ": accepted " + std::to_string(accepted.load()));
  }
  return 0;
}

// Sessions about to expire, asked for by six threads each: one refresh per
// session, and each session's threads get that session's new token.
int OneRefreshPerSession() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.config);
  for (int round = 0; round < 5; round++) {
    const int sessions = 4;
    iya_test_provider_set_expires_in(provider.stub, 20);
    std::vector<iya::Login> logins;
    for (int k = 0; k < sessions; k++)
      logins.push_back(SignIn(*rp, "user-" + std::to_string(k), "R-" + std::to_string(round) + "-" + std::to_string(k)));
    iya_test_provider_set_expires_in(provider.stub, 300);
    int before = provider.Note("token.refresh_token.issued");
    std::mutex mu;
    std::vector<std::set<std::string>> got(sessions);
    std::atomic<int> errors{0};
    Together(sessions * 6, [&](int i) {
      int k = i % sessions;
      try {
        auto access = rp->SessionAccessToken("R-" + std::to_string(round) + "-" + std::to_string(k));
        std::lock_guard<std::mutex> lock(mu);
        got[k].insert(access.access_token);
      } catch (const std::exception &) {
        errors++;
      }
    });
    if (errors) return Fail("a refresh failed");
    int refreshes = provider.Note("token.refresh_token.issued") - before;
    if (refreshes != sessions) return Fail("refreshes: " + std::to_string(refreshes));
    for (int k = 0; k < sessions; k++)
      if (got[k].size() != 1 || got[k].count(logins[k].access_token))
        return Fail("session " + std::to_string(k) + " handed out " + std::to_string(got[k].size()) + " tokens");
  }
  return 0;
}

// A store that holds one session's refresh until another session's refresh
// has written its entry: with one lock for every session the second waits
// for the first, and the hold times out.
struct HoldingStore : iya::SessionStore {
  iya::MemorySessionStore inner;
  std::string held;
  std::string other;
  // The keys the store holds them under (hashes of the ids).
  std::string held_key;
  std::string other_key;
  std::mutex mu;
  std::condition_variable cv;
  int held_gets = 0;
  bool reached = false;
  bool other_put = false;
  bool timed_out = false;
  std::atomic<bool> armed{false};  // set once both sessions are signed in
  bool Get(const std::string &id, iya::SessionTokens &out) override {
    bool got = inner.Get(id, out);
    if (armed && id == held_key) {
      std::unique_lock<std::mutex> lock(mu);
      if (++held_gets == 2) {
        reached = true;
        cv.notify_all();
        if (!cv.wait_for(lock, std::chrono::seconds(3), [&] { return other_put; })) timed_out = true;
      }
    }
    return got;
  }
  void Put(const std::string &id, const iya::SessionTokens &tokens) override {
    inner.Put(id, tokens);
    if (armed && id == other_key) {
      std::lock_guard<std::mutex> lock(mu);
      other_put = true;
      cv.notify_all();
    }
  }
  void Remove(const std::string &id) override { inner.Remove(id); }
};

int SessionsRefreshInParallel() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.config);
  for (int round = 0; round < 3; round++) {
    auto store = std::make_shared<HoldingStore>();
    store->held = "P-a-" + std::to_string(round);
    store->other = "P-b-" + std::to_string(round);
    rp->SetSessionStore(store);
    store->held_key = rp->SessionStoreKey(store->held);
    store->other_key = rp->SessionStoreKey(store->other);
    iya_test_provider_set_expires_in(provider.stub, 20);
    SignIn(*rp, "user-a", store->held);
    SignIn(*rp, "user-b", store->other);
    iya_test_provider_set_expires_in(provider.stub, 300);
    store->armed = true;
    std::thread a([&] {
      try {
        rp->SessionAccessToken(store->held);
      } catch (const std::exception &) {
      }
    });
    {
      std::unique_lock<std::mutex> lock(store->mu);
      store->cv.wait(lock, [&] { return store->reached; });
    }
    std::thread b([&] {
      try {
        rp->SessionAccessToken(store->other);
      } catch (const std::exception &) {
      }
    });
    a.join();
    b.join();
    rp->SetSessionStore(nullptr);
    if (store->timed_out) return Fail("one session's refresh waited for another session's");
  }
  return 0;
}

// A store whose second read of the session (the refresh's) starts a sign-out
// of it, and whose write waits (up to two seconds) for that sign-out to finish.
struct SignOutStore : iya::SessionStore {
  iya::MemorySessionStore inner;
  iya::RelyingParty *rp = nullptr;
  std::string target;
  // The key the store holds target under (a hash of it, never the id).
  std::string target_key;
  std::atomic<int> gets{0};
  std::thread remover;
  std::mutex mu;
  std::condition_variable cv;
  bool removed = false;
  bool Get(const std::string &id, iya::SessionTokens &out) override {
    bool got = inner.Get(id, out);
    if (id == target_key && ++gets == 2) {
      remover = std::thread([this] {
        rp->RemoveSession(target);
        std::lock_guard<std::mutex> lock(mu);
        removed = true;
        cv.notify_all();
      });
    }
    return got;
  }
  void Put(const std::string &id, const iya::SessionTokens &tokens) override {
    if (id == target_key && gets >= 2) {
      std::unique_lock<std::mutex> lock(mu);
      cv.wait_for(lock, std::chrono::seconds(2), [&] { return removed; });
    }
    inner.Put(id, tokens);
  }
  void Remove(const std::string &id) override { inner.Remove(id); }
};

// A sign-out during the session's refresh: the session stays signed out.
int SignOutDuringRefresh() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.config);
  for (int round = 0; round < 10; round++) {
    auto store = std::make_shared<SignOutStore>();
    store->rp = rp.get();
    store->target = "D-" + std::to_string(round);
    rp->SetSessionStore(store);
    store->target_key = rp->SessionStoreKey(store->target);
    iya_test_provider_set_expires_in(provider.stub, 20);
    SignIn(*rp, "user-1", store->target);
    iya_test_provider_set_expires_in(provider.stub, 300);
    try {
      rp->SessionAccessToken(store->target);
    } catch (const std::exception &) {
    }
    if (store->remover.joinable()) store->remover.join();
    iya::SessionTokens left;
    bool present = store->inner.Get(store->target_key, left);
    rp->SetSessionStore(nullptr);
    if (!store->removed) return Fail("the sign-out did not run");
    if (present) return Fail("round " + std::to_string(round) + ": the refresh put the signed-out session back");
  }
  return 0;
}

// A fresh relying party's first eight sign-ins at once fetch the provider's
// JWKS once between them.
int JwksFetchedOnce() {
  Provider provider;
  for (int round = 0; round < 5; round++) {
    auto rp = iya::RelyingParty::Create(provider.config);
    int before = provider.Note("jwks.fetched");
    std::atomic<int> errors{0};
    Together(8, [&](int i) {
      try {
        SignIn(*rp, "user-" + std::to_string(i), "");
      } catch (const std::exception &) {
        errors++;
      }
    });
    if (errors) return Fail("a sign-in failed");
    int fetches = provider.Note("jwks.fetched") - before;
    if (fetches != 1) return Fail("round " + std::to_string(round) + ": the JWKS was fetched " + std::to_string(fetches) + " times");
  }
  return 0;
}

// The session store under concurrent put, get and remove from sixteen threads:
// nothing lost, nothing crossed.
int SessionStoreUnderLoad() {
  iya::MemorySessionStore store;
  const int n = 16;
  const int per = 400;
  std::atomic<int> wrong{0};
  Together(n, [&](int t) {
    for (int k = 0; k < per; k++) {
      std::string id = "T" + std::to_string(t) + "-" + std::to_string(k);
      iya::SessionTokens tokens;
      tokens.access_token = "at-" + id;
      tokens.subject = "user-" + std::to_string(t);
      store.Put(id, tokens);
      iya::SessionTokens back;
      if (!store.Get(id, back) || back.access_token != "at-" + id) wrong++;
      if (k % 2) store.Remove(id);
    }
  });
  if (wrong) return Fail(std::to_string(wrong.load()) + " reads did not find their own entry");
  for (int t = 0; t < n; t++)
    for (int k = 0; k < per; k++) {
      std::string id = "T" + std::to_string(t) + "-" + std::to_string(k);
      iya::SessionTokens back;
      bool present = store.Get(id, back);
      if (present != (k % 2 == 0)) return Fail("entry " + id + (present ? " survived its removal" : " was lost"));
    }
  return 0;
}

// ---------------------------------------------------------------------------
// The Shared Signals receiver

// A Track and an Untrack of the same session at once, round after round, and
// eight sessions of one person tracked and untracked together: the
// transmitter's subject list always ends matching who is still tracked.
int TrackUntrackKeepsSubjects() {
  Transmitter tx;
  iya_test_tx_set_subjects(tx.tx, 1, 3);
  auto rx = Receiver(tx, [](const std::vector<std::string> &) {});
  rx->Start();
  const std::string person = "urn:uuid:person-1";
  for (int round = 0; round < 40; round++) {
    std::string id = "R-" + std::to_string(round);
    Together(2, [&](int i) {
      if (i == 0) rx->Track(id, person, "", "");
      else rx->Untrack(id);
    });
    rx->Untrack(id);
    if (iya_test_tx_has_subject(tx.tx, person.c_str()))
      return Fail("round " + std::to_string(round) + ": the subject stayed on the stream with no session");
  }
  for (int round = 0; round < 10; round++) {
    Together(8, [&](int k) {
      std::string id = "M-" + std::to_string(round) + "-" + std::to_string(k);
      rx->Track(id, person, "", "");
      if (k % 2) rx->Untrack(id);
    });
    if (!iya_test_tx_has_subject(tx.tx, person.c_str()))
      return Fail("round " + std::to_string(round) + ": four sessions are tracked and the subject is not on the stream");
    Together(8, [&](int k) {
      if (k % 2 == 0) rx->Untrack("M-" + std::to_string(round) + "-" + std::to_string(k));
    });
    if (iya_test_tx_has_subject(tx.tx, person.c_str()))
      return Fail("round " + std::to_string(round) + ": every session is untracked and the subject is still on the stream");
  }
  rx->Stop();
  return 0;
}

// A session-revoked for one person, while four people are signed in twice
// each, ends that person's sessions only; four polls at once handle it once.
int RevocationEndsOnlyThatPerson() {
  Transmitter tx;
  std::mutex mu;
  std::vector<std::string> ended;
  auto rx = Receiver(tx, [&](const std::vector<std::string> &ids) {
    std::lock_guard<std::mutex> lock(mu);
    ended.insert(ended.end(), ids.begin(), ids.end());
  });
  rx->Start();
  AfterFirstPoll(tx);
  for (int round = 0; round < 5; round++) {
    {
      std::lock_guard<std::mutex> lock(mu);
      ended.clear();
    }
    Together(8, [&](int i) {
      std::string person = "user-" + std::to_string(i % 4);
      rx->Track("L-" + std::to_string(round) + "-" + std::to_string(i), person, person + "@example.com", "");
    });
    tx.Deliver(tx.IssSub("user-" + std::to_string(round % 4)));
    Together(4, [&](int) {
      try {
        rx->PollOnce();
      } catch (const std::exception &) {
      }
    });
    std::set<std::string> want = {"L-" + std::to_string(round) + "-" + std::to_string(round % 4),
                                  "L-" + std::to_string(round) + "-" + std::to_string(round % 4 + 4)};
    std::lock_guard<std::mutex> lock(mu);
    std::set<std::string> got(ended.begin(), ended.end());
    if (got != want || ended.size() != 2)
      return Fail("round " + std::to_string(round) + ": ended " + std::to_string(ended.size()) + " sessions, not that person's two");
    for (int i = 0; i < 8; i++) rx->Untrack("L-" + std::to_string(round) + "-" + std::to_string(i));
  }
  rx->Stop();
  return 0;
}

// Stop returns only after a callback under way has returned, whether the
// background loop or the application's own PollOnce is running it.
int StopWaitsForCallbacks() {
  for (int which = 0; which < 2; which++) {
    for (int round = 0; round < 3; round++) {
      Transmitter tx;
      std::atomic<bool> entered{false};
      std::atomic<bool> inside{false};
      std::atomic<int> calls{0};
      auto rx = Receiver(tx, [&](const std::vector<std::string> &) {
        inside = true;
        entered = true;
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        calls++;
        inside = false;
      });
      rx->Track("L-1", "user-9", "", "");
      std::thread poller;
      if (which == 0) {
        // The background loop's first poll runs the callback.
        tx.Deliver(tx.IssSub("user-9"));
        rx->Start();
      } else {
        // The application's PollOnce runs it while the loop sleeps.
        rx->Start();
        AfterFirstPoll(tx);
        tx.Deliver(tx.IssSub("user-9"));
        poller = std::thread([&] {
          try {
            rx->PollOnce();
          } catch (const std::exception &) {
          }
        });
      }
      for (int i = 0; i < 500 && !entered; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
      if (!entered) return Fail("the callback never ran");
      rx->Stop();
      bool still = inside;
      int after = calls;
      std::this_thread::sleep_for(std::chrono::milliseconds(400));
      if (poller.joinable()) poller.join();
      if (still) return Fail(std::string(which ? "PollOnce" : "the loop") + ": a callback was still running when Stop returned");
      if (calls != after) return Fail("a callback ran after Stop returned");
    }
  }
  return 0;
}

// ---------------------------------------------------------------------------
// The C API

// iya_oidc_dpop_jkt and iya_oidc_receiver_stream_id from many threads at
// once: the same text every time, from a pointer that no call rewrites.
int CApiGettersAreStable() {
  Provider provider;
  iya_test_provider_set_dpop(provider.stub, 1);
  iya_oidc_rp *rp = nullptr;
  iya_oidc_error err;
  if (iya_oidc_create(provider.config.c_str(), &rp, &err) != IYA_OIDC_OK) return Fail(err.message);
  std::string jkt = iya_oidc_dpop_jkt(rp);
  if (jkt.empty()) return Fail("no DPoP thumbprint");
  Transmitter tx;
  iya_oidc_receiver *rx = nullptr;
  if (iya_oidc_receiver_new(tx.url().c_str(), [](const char **, size_t, void *) {}, nullptr, "Bearer app-token", 60000,
                            &rx, &err) != IYA_OIDC_OK)
    return Fail(err.message);
  if (iya_oidc_receiver_start(rx, &err) != IYA_OIDC_OK) return Fail(err.message);
  std::string stream = iya_oidc_receiver_stream_id(rx);
  std::atomic<int> wrong{0};
  Together(8, [&](int) {
    for (int k = 0; k < 2000; k++) {
      const char *a = iya_oidc_dpop_jkt(rp);
      const char *b = iya_oidc_receiver_stream_id(rx);
      if (jkt != a || stream != b) wrong++;
    }
  });
  iya_oidc_receiver_stop(rx);
  iya_oidc_receiver_free(rx);
  iya_oidc_rp_free(rp);
  if (wrong) return Fail(std::to_string(wrong.load()) + " reads saw another value");
  return 0;
}

// ---------------------------------------------------------------------------
// The demo

int FreePort() {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0) {
    ::close(fd);
    return 0;
  }
  socklen_t len = sizeof addr;
  getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
  int port = ntohs(addr.sin_port);
  ::close(fd);
  return port;
}

// One browser: its own cookie jar.
struct Browser {
  std::string origin;
  std::map<std::string, std::string> jar;

  iya::HttpResult Get(const std::string &url, const std::string &method = "GET") {
    std::vector<std::pair<std::string, std::string>> headers;
    if (url.rfind(origin, 0) == 0 && !jar.empty()) {
      std::string cookie;
      for (const auto &kv : jar) cookie += (cookie.empty() ? "" : "; ") + kv.first + "=" + kv.second;
      headers.emplace_back("Cookie", cookie);
    }
    std::string empty;
    iya::HttpResult res = iya::Send(url, method, headers, method == "POST" ? &empty : nullptr, "", "protocol");
    if (url.rfind(origin, 0) == 0)
      for (const auto &kv : res.headers) {
        if (strcasecmp(kv.first.c_str(), "Set-Cookie") != 0) continue;
        std::string pair = kv.second.substr(0, kv.second.find(';'));
        auto eq = pair.find('=');
        std::string name = pair.substr(0, eq);
        std::string value = eq == std::string::npos ? "" : pair.substr(eq + 1);
        if (value.empty()) jar.erase(name);
        else jar[name] = value;
      }
    return res;
  }

  std::string SignIn() {
    auto login = Get(origin + "/login");
    if (login.status != 302) return "login answered " + std::to_string(login.status);
    auto provider = Get(login.header("Location"));
    if (provider.status != 302) return "the provider answered " + std::to_string(provider.status);
    auto callback = Get(provider.header("Location"));
    if (callback.status != 303) return "the callback answered " + std::to_string(callback.status) + ": " + callback.body;
    return "";
  }

  // The sub /live-status shows for this browser, or "" when signed out.
  std::string Who() {
    auto res = Get(origin + "/live-status");
    if (res.status != 200) return "status " + std::to_string(res.status);
    iya::J doc = iya::Parse(res.body);
    const iya::J *signed_in = doc.find("signedIn");
    if (!signed_in || signed_in->type != iya::JType::Bool || !signed_in->b) return "";
    return iya::Sprint(doc.find("sub"));
  }
};

// Eight browsers sign eight people in to the demo at once (the stub provider
// signs a new person in for each), each keeps seeing only its own person, one
// person's sign-out leaves the rest signed in, a second sign-in in a browser
// ends its first session, and a session-revoked for one person ends only that
// person's session, also when the event names a provider session the demo
// never tracked.
int DemoServesUsersConcurrently(const char *demo) {
  if (!demo || !*demo) return Fail("no demo binary given");
  Provider provider;
  iya_test_provider_set_dpop(provider.stub, 1);
  iya_test_provider_set_distinct_users(provider.stub, 1);
  Transmitter tx;
  int port = FreePort();
  if (!port) return Fail("no free port");
  iya::J config = iya::Parse(provider.config);
  iya::J ssf = iya::J::obj();
  ssf.set("transmitter", iya::J::str(tx.url()));
  ssf.set("pollIntervalMs", iya::J::integer(100));
  config.set("ssf", ssf);
  char dir_template[] = "/tmp/oidcdemoXXXXXX";
  char *dir = mkdtemp(dir_template);
  if (!dir) return Fail("mkdtemp");
  std::string path = std::string(dir) + "/oidc.json";
  {
    std::ofstream out(path);
    out << iya::Stringify(config);
  }
  pid_t pid = fork();
  if (pid == 0) {
    setenv("PORT", std::to_string(port).c_str(), 1);
    setenv("OIDC_CONFIG", path.c_str(), 1);
    setenv("SESSION_SECRET", "concurrency-test-secret", 1);
    unsetenv("PUBLIC_URL");
    execl(demo, demo, static_cast<char *>(nullptr));
    _exit(127);
  }
  int rc = 0;
  std::string origin = "http://127.0.0.1:" + std::to_string(port);
  auto stop_demo = [&] {
    kill(pid, SIGTERM);
    int status = 0;
    waitpid(pid, &status, 0);
    unlink(path.c_str());
    rmdir(dir);
  };
  bool up = false;
  for (int i = 0; i < 100 && !up; i++) {
    try {
      Browser probe{origin, {}};
      up = probe.Get(origin + "/healthz").status == 200;
    } catch (const std::exception &) {
    }
    if (!up) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  if (!up) {
    stop_demo();
    return Fail("the demo did not start");
  }
  // The first request builds the relying party and starts the receiver.
  Browser warm{origin, {}};
  warm.Get(origin + "/");
  const int n = 8;
  std::vector<Browser> browsers(n, Browser{origin, {}});
  std::vector<std::string> errors(n);
  Together(n, [&](int i) {
    try {
      errors[i] = browsers[i].SignIn();
    } catch (const std::exception &e) {
      errors[i] = e.what();
    }
  });
  for (int i = 0; i < n && !rc; i++)
    if (!errors[i].empty()) rc = Fail("browser " + std::to_string(i) + ": " + errors[i]);
  // Who each browser signed in as, then the same answer every time, from all
  // browsers at once.
  std::vector<std::string> person(n);
  if (!rc) {
    std::set<std::string> distinct;
    for (int i = 0; i < n; i++) {
      person[i] = browsers[i].Who();
      distinct.insert(person[i]);
    }
    if (distinct.size() != static_cast<size_t>(n) || distinct.count(""))
      rc = Fail("the browsers do not each have their own signed-in person");
  }
  if (!rc) {
    std::vector<std::string> wrong(n);
    Together(n, [&](int i) {
      try {
        for (int k = 0; k < 5; k++) {
          std::string got = browsers[i].Who();
          if (got != person[i]) {
            wrong[i] = got.empty() ? "nobody" : got;
            return;
          }
        }
      } catch (const std::exception &e) {
        wrong[i] = e.what();
      }
    });
    for (int i = 0; i < n && !rc; i++)
      if (!wrong[i].empty()) rc = Fail("browser " + std::to_string(i) + " (" + person[i] + ") sees " + wrong[i]);
  }
  if (!rc) {
    browsers[0].Get(origin + "/logout", "POST");
    if (!browsers[0].Who().empty()) rc = Fail("browser 0 is still signed in after signing out");
    for (int i = 1; i < n && !rc; i++)
      if (browsers[i].Who() != person[i]) rc = Fail("browser 0's sign-out ended browser " + std::to_string(i));
  }
  if (!rc) {
    // Browser 5's person by the person alone (the receiver matches it),
    // browser 3's with a provider session the demo never tracked (the demo
    // matches the person).
    tx.Deliver(tx.IssSub(person[5]));
    tx.Deliver("{\"format\":\"complex\",\"user\":" + tx.IssSub(person[3]) +
               ",\"session\":{\"format\":\"opaque\",\"id\":\"not-tracked\"}}");
    bool done = false;
    for (int i = 0; i < 100 && !done; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      done = browsers[3].Who().empty() && browsers[5].Who().empty() && iya_test_tx_ack_count(tx.tx) >= 2;
    }
    if (!done) rc = Fail("the session-revoked events did not end browser 3's and browser 5's sessions");
    for (int i = 1; i < n && !rc; i++) {
      if (i == 3 || i == 5) continue;
      if (browsers[i].Who() != person[i])
        rc = Fail("a session-revoked for another person ended browser " + std::to_string(i));
    }
  }
  if (!rc) {
    // Browser 1 signs in again: its first session ends; its jar holds the new one.
    std::string old_cookie = browsers[1].jar["oidc_caep_risc_c_sid"];
    std::string err = browsers[1].SignIn();
    if (!err.empty()) rc = Fail("second sign-in: " + err);
    Browser stale{origin, {{"oidc_caep_risc_c_sid", old_cookie}}};
    if (!rc && !stale.Who().empty()) rc = Fail("the first session of a browser that signed in again is still live");
    if (!rc) person[1] = browsers[1].Who();
  }
  stop_demo();
  return rc;
}

}  // namespace

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc < 2) return Fail("usage: oidc_concurrency_tests <case> [demo binary]");
  std::string name = argv[1];
  std::map<std::string, std::function<int()>> cases = {
      {"concurrency_MultipleUsersSignIn", MultipleUsersSignIn},
      {"concurrency_CallbackAcceptedOnce", CallbackAcceptedOnce},
      {"concurrency_OneRefreshPerSession", OneRefreshPerSession},
      {"concurrency_SessionsRefreshInParallel", SessionsRefreshInParallel},
      {"concurrency_SignOutDuringRefresh", SignOutDuringRefresh},
      {"concurrency_JwksFetchedOnce", JwksFetchedOnce},
      {"concurrency_SessionStoreUnderLoad", SessionStoreUnderLoad},
      {"concurrency_TrackUntrackKeepsSubjects", TrackUntrackKeepsSubjects},
      {"concurrency_RevocationEndsOnlyThatPerson", RevocationEndsOnlyThatPerson},
      {"concurrency_StopWaitsForCallbacks", StopWaitsForCallbacks},
      {"concurrency_CApiGettersAreStable", CApiGettersAreStable},
      {"concurrency_DemoServesUsersConcurrently", [&] { return DemoServesUsersConcurrently(argc > 2 ? argv[2] : ""); }},
  };
  auto it = cases.find(name);
  if (it == cases.end()) return Fail("no case " + name);
  try {
    int rc = it->second();
    if (rc == 0) std::printf("ok %s\n", name.c_str());
    return rc;
  } catch (const std::exception &e) {
    return Fail(name + " threw: " + e.what());
  }
}

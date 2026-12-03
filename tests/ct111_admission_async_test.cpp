#include "ct111admissionasync.h"

#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using ct111admission::AdmissionJob;
using ct111admission::AdmissionResult;
using ct111admission::Clock;
using ct111admission::CompletionGate;
using ct111admission::Deadline;
using ct111admission::WorkerPool;

static AdmissionJob Job(std::uint64_t id, Deadline deadline, std::string ticket = "opaque")
{
    AdmissionJob job;
    job.sessionId = id;
    job.generation = id + 100;
    job.deadline = deadline;
    job.ticket = std::move(ticket);
    return job;
}

static void TestGateDeadlineDisconnectAndDuplicate()
{
    CompletionGate gate;
    const auto now = Clock::time_point{} + 10s;
    std::uint64_t generation = 0;
    assert(gate.Begin(7, now + 500ms, generation));
    assert(!gate.Begin(7, now + 1s, generation));
    assert(gate.IsPending(7, generation));
    assert(gate.Complete(7, generation, now + 499ms));
    assert(!gate.IsPending(7, generation));
    assert(!gate.Complete(7, generation, now + 499ms)); // duplicate callback
    gate.Forget(7, generation);

    std::uint64_t timeoutGeneration = 0;
    assert(gate.Begin(7, now + 500ms, timeoutGeneration));
    assert(gate.Expire(7, timeoutGeneration, now + 500ms));
    assert(!gate.Complete(7, timeoutGeneration, now + 501ms)); // late success
    gate.Forget(7, timeoutGeneration);

    std::uint64_t disconnectedGeneration = 0;
    assert(gate.Begin(7, now + 500ms, disconnectedGeneration));
    assert(gate.Invalidate(7, disconnectedGeneration));
    assert(!gate.IsPending(7, disconnectedGeneration));
    assert(!gate.Complete(7, disconnectedGeneration, now + 10ms)); // disconnect
    std::uint64_t nextGeneration = 0;
    assert(gate.Begin(7, now + 1s, nextGeneration));
    assert(nextGeneration != disconnectedGeneration);
    assert(!gate.Complete(7, disconnectedGeneration, now + 20ms)); // stale generation
    assert(gate.Complete(7, nextGeneration, now + 20ms));
}

static void TestTicketGatePreservesGuestAndLegacyPaths()
{
    constexpr int guestLogin = 1;
    constexpr int authenticatedLogin = 2;
    assert(!ct111admission::UsesTicketAdmission(false, true, authenticatedLogin, authenticatedLogin));
    assert(!ct111admission::UsesTicketAdmission(true, false, authenticatedLogin, authenticatedLogin));
    assert(!ct111admission::UsesTicketAdmission(true, true, guestLogin, authenticatedLogin));
    assert(ct111admission::UsesTicketAdmission(true, true, authenticatedLogin, authenticatedLogin));
}

static void TestEventLoopRemainsResponsiveAndAdapterFailureDenies()
{
    std::mutex mutex;
    std::condition_variable condition;
    bool workStarted = false;
    bool releaseWork = false;
    std::promise<AdmissionResult> completed;
    auto future = completed.get_future();
    std::promise<bool> nextLobbyTurn;
    auto lobbyFuture = nextLobbyTurn.get_future();

    WorkerPool pool(1, 1,
        [&](AdmissionJob &, AdmissionResult &) {
            std::unique_lock<std::mutex> lock(mutex);
            workStarted = true;
            condition.notify_all();
            condition.wait(lock, [&] { return releaseWork; });
            throw std::runtime_error("fake adapter unavailable");
        },
        [&](AdmissionResult &&result) { completed.set_value(std::move(result)); });

    // The fake lobby loop submits, then immediately processes its next turn.
    // The adapter worker remains blocked until the test explicitly releases it.
    std::thread fakeLobby([&] {
        const bool submitted = pool.Submit(Job(1, Clock::now() + 2s));
        nextLobbyTurn.set_value(submitted);
    });
    {
        std::unique_lock<std::mutex> lock(mutex);
        assert(condition.wait_for(lock, 1s, [&] { return workStarted; }));
    }
    assert(lobbyFuture.wait_for(100ms) == std::future_status::ready);
    assert(lobbyFuture.get());
    fakeLobby.join();
    assert(future.wait_for(0ms) == std::future_status::timeout);
    {
        std::lock_guard<std::mutex> lock(mutex);
        releaseWork = true;
    }
    condition.notify_all();
    AdmissionResult result = future.get();
    assert(!result.accepted); // worker exception fails closed
}

static void TestConsumedTicketWithoutResponseFailsClosed()
{
    std::atomic<bool> ticketConsumed{false};
    std::atomic<unsigned> adapterCalls{0};
    std::promise<AdmissionResult> completed;
    auto future = completed.get_future();
    WorkerPool pool(1, 1,
        [&](AdmissionJob &, AdmissionResult &result) {
            ++adapterCalls;
            ticketConsumed = true; // fake adapter commits one-use consumption
            result.accepted = false; // response is lost/ambiguous; never retry
        },
        [&](AdmissionResult &&result) { completed.set_value(std::move(result)); });
    assert(pool.Submit(Job(9, Clock::now() + 1s, "single-use")));
    const AdmissionResult result = future.get();
    assert(ticketConsumed);
    assert(adapterCalls == 1);
    assert(!result.accepted);
}

static void TestQueueOverflowAndQueueWaitConsumesDeadline()
{
    std::mutex mutex;
    std::condition_variable condition;
    bool firstStarted = false;
    bool releaseFirst = false;
    std::atomic<unsigned> workCalls{0};
    std::promise<AdmissionResult> firstCompleted;
    std::promise<AdmissionResult> queuedExpired;
    auto firstFuture = firstCompleted.get_future();
    auto expiredFuture = queuedExpired.get_future();

    WorkerPool pool(1, 1,
        [&](AdmissionJob &job, AdmissionResult &result) {
            ++workCalls;
            if (job.sessionId == 1) {
                std::unique_lock<std::mutex> lock(mutex);
                firstStarted = true;
                condition.notify_all();
                condition.wait(lock, [&] { return releaseFirst; });
                result.accepted = true;
                result.playerDbId = 23;
                result.canonicalName = "server-canonical";
            } else {
                result.accepted = true;
            }
        },
        [&](AdmissionResult &&result) {
            if (result.sessionId == 1)
                firstCompleted.set_value(std::move(result));
            else
                queuedExpired.set_value(std::move(result));
        });

    assert(pool.Submit(Job(1, Clock::now() + 2s)));
    {
        std::unique_lock<std::mutex> lock(mutex);
        assert(condition.wait_for(lock, 1s, [&] { return firstStarted; }));
    }

    const Deadline shortDeadline = Clock::now() + 80ms;
    assert(pool.Submit(Job(2, shortDeadline)));
    assert(!pool.Submit(Job(3, Clock::now() + 2s))); // one queued slot is full
    std::this_thread::sleep_for(100ms);
    {
        std::lock_guard<std::mutex> lock(mutex);
        releaseFirst = true;
    }
    condition.notify_all();
    assert(firstFuture.get().accepted);
    assert(!expiredFuture.get().accepted); // worker refuses expired queued work
    assert(workCalls == 1); // expired job never called the fake adapter
}

static void TestShutdownDropsQueueAndRejectsNewWork()
{
    std::mutex mutex;
    std::condition_variable condition;
    bool running = false;
    bool releaseRunning = false;
    std::atomic<unsigned> workCalls{0};
    std::promise<void> stopStarted;
    WorkerPool pool(1, 1,
        [&](AdmissionJob &, AdmissionResult &result) {
            ++workCalls;
            std::unique_lock<std::mutex> lock(mutex);
            running = true;
            condition.notify_all();
            condition.wait(lock, [&] { return releaseRunning; });
            result.accepted = true;
        },
        [&](AdmissionResult &&) {});

    assert(pool.Submit(Job(1, Clock::now() + 2s)));
    {
        std::unique_lock<std::mutex> lock(mutex);
        assert(condition.wait_for(lock, 1s, [&] { return running; }));
    }
    assert(pool.Submit(Job(2, Clock::now() + 2s)));
    std::thread stopper([&] {
        stopStarted.set_value();
        pool.Stop();
    });
    stopStarted.get_future().wait();
    const auto shutdownDeadline = Clock::now() + 1s;
    while (!pool.IsStopping() && Clock::now() < shutdownDeadline)
        std::this_thread::sleep_for(1ms);
    assert(pool.IsStopping());
    {
        std::lock_guard<std::mutex> lock(mutex);
        releaseRunning = true;
    }
    condition.notify_all();
    stopper.join();
    assert(!pool.Submit(Job(3, Clock::now() + 2s)));
    assert(workCalls == 1); // queued work was dropped during shutdown
}

int main()
{
    TestGateDeadlineDisconnectAndDuplicate();
    TestTicketGatePreservesGuestAndLegacyPaths();
    TestEventLoopRemainsResponsiveAndAdapterFailureDenies();
    TestConsumedTicketWithoutResponseFailsClosed();
    TestQueueOverflowAndQueueWaitConsumesDeadline();
    TestShutdownDropsQueueAndRejectsNewWork();
}

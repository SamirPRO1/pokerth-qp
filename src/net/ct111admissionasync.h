#ifndef POKERTH_CT111_ADMISSION_ASYNC_H
#define POKERTH_CT111_ADMISSION_ASYNC_H

#include <openssl/crypto.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace ct111admission {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;

// This predicate keeps the worker path confined to the build- and runtime-
// gated authenticated ticket login. Guest and legacy requests never queue.
inline bool UsesTicketAdmission(bool featureEnabled, bool runtimeRequired,
                                int loginType, int authenticatedLoginType)
{
    return featureEnabled && runtimeRequired && loginType == authenticatedLoginType;
}

// Owned only by the lobby thread. Worker callbacks are accepted once, for the
// current generation, and strictly before the original enqueue deadline.
class CompletionGate
{
public:
    enum class State { Pending, Completed, Expired, Invalidated };

    bool Begin(std::uint64_t sessionId, Deadline deadline, std::uint64_t &generation)
    {
        auto found = m_entries.find(sessionId);
        if (found != m_entries.end() && found->second.state == State::Pending)
            return false;

        ++m_nextGeneration;
        if (m_nextGeneration == 0)
            ++m_nextGeneration;
        generation = m_nextGeneration;
        m_entries[sessionId] = Entry{generation, deadline, State::Pending};
        return true;
    }

    bool Complete(std::uint64_t sessionId, std::uint64_t generation, Clock::time_point now)
    {
        auto found = FindPending(sessionId, generation);
        if (found == m_entries.end() || now >= found->second.deadline)
            return false;
        found->second.state = State::Completed;
        return true;
    }

    bool Expire(std::uint64_t sessionId, std::uint64_t generation, Clock::time_point now)
    {
        auto found = FindPending(sessionId, generation);
        if (found == m_entries.end() || now < found->second.deadline)
            return false;
        found->second.state = State::Expired;
        return true;
    }

    bool Invalidate(std::uint64_t sessionId, std::uint64_t generation)
    {
        auto found = FindPending(sessionId, generation);
        if (found == m_entries.end())
            return false;
        found->second.state = State::Invalidated;
        return true;
    }

    void Forget(std::uint64_t sessionId, std::uint64_t generation)
    {
        auto found = m_entries.find(sessionId);
        if (found != m_entries.end() && found->second.generation == generation
                && found->second.state != State::Pending)
            m_entries.erase(found);
    }

    bool IsPending(std::uint64_t sessionId, std::uint64_t generation) const
    {
        auto found = m_entries.find(sessionId);
        return found != m_entries.end() && found->second.generation == generation
               && found->second.state == State::Pending;
    }

private:
    struct Entry {
        std::uint64_t generation;
        Deadline deadline;
        State state;
    };

    std::map<std::uint64_t, Entry>::iterator FindPending(std::uint64_t sessionId,
                                                         std::uint64_t generation)
    {
        auto found = m_entries.find(sessionId);
        if (found == m_entries.end() || found->second.generation != generation
                || found->second.state != State::Pending)
            return m_entries.end();
        return found;
    }

    std::map<std::uint64_t, Entry> m_entries;
    std::uint64_t m_nextGeneration = 0;
};

struct AdmissionJob
{
    std::uint64_t sessionId = 0;
    std::uint64_t generation = 0;
    Deadline deadline{};
    std::string requestId;
    std::string ticket;
    bool cancelReserved = false;

    AdmissionJob() = default;
    AdmissionJob(const AdmissionJob &) = delete;
    AdmissionJob &operator=(const AdmissionJob &) = delete;

    AdmissionJob(AdmissionJob &&other) noexcept
        : sessionId(other.sessionId),
          generation(other.generation),
          deadline(other.deadline),
          requestId(std::move(other.requestId)),
          ticket(std::move(other.ticket)),
          cancelReserved(other.cancelReserved)
    {
        other.CleanseTicket();
    }

    AdmissionJob &operator=(AdmissionJob &&other) noexcept
    {
        if (this != &other) {
            CleanseTicket();
            sessionId = other.sessionId;
            generation = other.generation;
            deadline = other.deadline;
            requestId = std::move(other.requestId);
            ticket = std::move(other.ticket);
            cancelReserved = other.cancelReserved;
            other.CleanseTicket();
        }
        return *this;
    }

    ~AdmissionJob()
    {
        CleanseTicket();
    }

    void CleanseTicket() noexcept
    {
        if (!ticket.empty())
            OPENSSL_cleanse(ticket.data(), ticket.size());
        ticket.clear();
    }
};

// Separately serviced bounded control lane. Capacity is reserved before a
// normal admission job is accepted, so every accepted attempt can enqueue its
// cleanup without competing with a saturated admission queue.
class CancellationLane
{
public:
    class Reservation
    {
    public:
        ~Reservation()
        {
            if (m_lane && m_held)
                m_lane->Release();
        }
        Reservation(const Reservation &) = delete;
        Reservation &operator=(const Reservation &) = delete;
        bool Enqueue(std::function<bool()> work)
        {
            return m_lane && m_lane->Enqueue(m_held, std::move(work));
        }
    private:
        friend class CancellationLane;
        Reservation(CancellationLane *lane, bool held) : m_lane(lane), m_held(held) {}
        CancellationLane *m_lane;
        bool m_held;
    };

    explicit CancellationLane(std::size_t capacity) : m_capacity(capacity)
    {
        if (capacity == 0)
            throw std::invalid_argument("invalid cancellation lane capacity");
        try {
            for (unsigned i = 0; i < 2; ++i)
                m_workers.emplace_back([this] { Loop(); });
        } catch (...) {
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_stopping = true;
            }
            m_ready.notify_all();
            for (std::thread &worker : m_workers)
                if (worker.joinable()) worker.join();
            throw;
        }
    }

    ~CancellationLane() { StopAndDrain(); }

    std::shared_ptr<Reservation> AdoptReservation(bool held)
    {
        return std::shared_ptr<Reservation>(new Reservation(this, held));
    }

    bool Reserve()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_stopping || m_reserved >= m_capacity)
            return false;
        ++m_reserved;
        return true;
    }

    void Release() noexcept
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_reserved != 0)
            --m_reserved;
    }

    bool Enqueue(bool &reservation, std::function<bool()> work)
    {
        if (!reservation || !work)
            return false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stopping)
                return false;
            m_queue.push_back(PendingWork{std::move(work), 0, Clock::now()});
            reservation = false;
        }
        m_ready.notify_one();
        return true;
    }

    void StopAndDrain()
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_stopping = true;
        }
        // In-flight callbacks get to finish. Queued unresolved callbacks are
        // retained durably and reconciled by the next owner epoch.
        m_ready.notify_all();
        for (std::thread &worker : m_workers)
            if (worker.joinable()) worker.join();
        m_workers.clear();
    }

private:
    void Log(const std::string &message)
    {
        std::lock_guard<std::mutex> lock(m_logMutex);
        std::clog << message << std::endl;
    }

    struct PendingWork
    {
        std::function<bool()> work;
        unsigned retryRounds;
        Clock::time_point nextAttempt;
    };

    void Loop()
    {
        for (;;) {
            PendingWork pending;
            {
                std::unique_lock<std::mutex> lock(m_mutex);
                for (;;) {
                    if (m_stopping) {
                        const std::size_t abandoned = m_queue.size();
                        m_queue.clear();
                        m_reserved -= std::min(m_reserved, abandoned);
                        lock.unlock();
                        if (abandoned != 0)
                            Log("ct111_cancel_lane=queued_unresolved_on_shutdown count="
                                + std::to_string(abandoned) + "; next owner epoch must reconcile");
                        return;
                    }
                    if (m_queue.empty()) {
                        m_ready.wait(lock, [this] { return m_stopping || !m_queue.empty(); });
                        continue;
                    }
                    auto next = std::min_element(m_queue.begin(), m_queue.end(),
                        [](const PendingWork &a, const PendingWork &b) {
                            return a.nextAttempt < b.nextAttempt;
                        });
                    if (!m_stopping && next->nextAttempt > Clock::now()) {
                        m_ready.wait_until(lock, next->nextAttempt);
                        continue;
                    }
                    pending = std::move(*next);
                    m_queue.erase(next);
                    break;
                }
            }

            bool complete = false;
            try { complete = pending.work(); }
            catch (...) {
                Log("ct111_cancel_lane=retryable_work_failure");
            }
            if (complete) {
                Release();
                Log("ct111_cancel_lane=cleanup_resolved retry_round="
                    + std::to_string(pending.retryRounds));
                continue;
            }
            ++pending.retryRounds;
            const unsigned shift = std::min(pending.retryRounds - 1, 6u);
            const auto delay = std::min(std::chrono::milliseconds(100) * (1u << shift),
                                        std::chrono::milliseconds(5000));
            pending.nextAttempt = Clock::now() + delay;
            const unsigned retryRounds = pending.retryRounds;
            bool stopping = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                stopping = m_stopping;
                if (stopping) {
                    if (m_reserved != 0) --m_reserved;
                } else {
                    m_queue.emplace_back(std::move(pending));
                }
            }
            if (stopping) {
                Log("ct111_cancel_lane=inflight_unresolved_on_shutdown; "
                    "next owner epoch must reconcile");
                continue;
            }
            Log("ct111_cancel_lane=retry_scheduled retry_round="
                + std::to_string(retryRounds) + " delay_ms=" + std::to_string(delay.count()));
            m_ready.notify_all();
        }
    }

    const std::size_t m_capacity;
    std::mutex m_mutex;
    std::mutex m_logMutex;
    std::condition_variable m_ready;
    std::deque<PendingWork> m_queue;
    std::vector<std::thread> m_workers;
    std::size_t m_reserved = 0;
    bool m_stopping = false;
};

struct AdmissionResult
{
    std::uint64_t sessionId = 0;
    std::uint64_t generation = 0;
    bool accepted = false;
    unsigned playerDbId = 0;
    std::string canonicalName;
    std::string requestId;
    // Present only for an ACTIVE attempt whose identity must be closed if the
    // event-loop publication decision loses its deadline/session race.
    std::function<bool()> closeLifecycle;

    bool ScheduleLifecycleClose()
    {
        if (!closeLifecycle)
            return true;
        auto close = std::move(closeLifecycle);
        try { return close(); }
        catch (...) { return false; }
    }
};

// Fixed worker count and bounded waiting queue. Submit is non-blocking aside
// from a short mutex hold; Work runs only on workers and Dispatch must hand the
// result back to the owning event loop.
class WorkerPool
{
public:
    using Work = std::function<void(AdmissionJob &, AdmissionResult &,
                                    std::function<bool(std::function<bool()>)>)>;
    using Dispatch = std::function<void(AdmissionResult &&)>;

    WorkerPool(std::size_t workerCount, std::size_t queueCapacity, Work work, Dispatch dispatch)
        : m_queueCapacity(queueCapacity), m_cancelLane(workerCount + queueCapacity + 1024),
          m_work(std::move(work)), m_dispatch(std::move(dispatch))
    {
        if (workerCount == 0 || queueCapacity == 0 || !m_work || !m_dispatch)
            throw std::invalid_argument("invalid admission worker pool configuration");
        try {
            for (std::size_t i = 0; i < workerCount; ++i)
                m_workers.emplace_back([this] { WorkerLoop(); });
        } catch (...) {
            Stop();
            throw;
        }
    }

    WorkerPool(const WorkerPool &) = delete;
    WorkerPool &operator=(const WorkerPool &) = delete;

    ~WorkerPool()
    {
        Stop();
    }

    bool IsStopping() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_stopping;
    }

    bool Submit(AdmissionJob &&job)
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stopping || m_queue.size() >= m_queueCapacity || !m_cancelLane.Reserve())
                return false;
            try {
                m_queue.emplace_back(std::move(job));
                m_queue.back().cancelReserved = true;
            } catch (...) {
                m_cancelLane.Release();
                throw;
            }
        }
        m_ready.notify_one();
        return true;
    }

    void Stop()
    {
        std::lock_guard<std::mutex> stopLock(m_stopMutex);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (!m_stopping) {
                m_stopping = true;
                for (const AdmissionJob &job : m_queue)
                    if (job.cancelReserved) m_cancelLane.Release();
                m_queue.clear(); // AdmissionJob destructors cleanse queued tickets.
            }
        }
        m_ready.notify_all();
        for (std::thread &worker : m_workers) {
            if (worker.joinable())
                worker.join();
        }
        m_workers.clear();
        m_cancelLane.StopAndDrain();
    }

private:
    void WorkerLoop()
    {
        for (;;) {
            AdmissionJob job;
            {
                std::unique_lock<std::mutex> lock(m_mutex);
                m_ready.wait(lock, [this] { return m_stopping || !m_queue.empty(); });
                if (m_stopping)
                    return;
                job = std::move(m_queue.front());
                m_queue.pop_front();
            }

            AdmissionResult result;
            result.sessionId = job.sessionId;
            result.generation = job.generation;
            result.requestId = job.requestId;
            auto reservation = m_cancelLane.AdoptReservation(job.cancelReserved);
            job.cancelReserved = false;
            if (Clock::now() < job.deadline) {
                try {
                    auto enqueueCancel = [reservation](std::function<bool()> work) {
                        return reservation->Enqueue(std::move(work));
                    };
                    m_work(job, result, enqueueCancel);
                } catch (...) {
                    result.accepted = false;
                    result.playerDbId = 0;
                    result.canonicalName.clear();
                    if (result.closeLifecycle)
                        result.ScheduleLifecycleClose();
                }
            }
            if (!IsStopping()) {
                try {
                    m_dispatch(std::move(result));
                } catch (...) {
                    result.ScheduleLifecycleClose();
                }
            } else {
                result.ScheduleLifecycleClose();
            }
        }
    }

    const std::size_t m_queueCapacity;
    CancellationLane m_cancelLane;
    Work m_work;
    Dispatch m_dispatch;
    mutable std::mutex m_mutex;
    std::mutex m_stopMutex;
    std::condition_variable m_ready;
    std::deque<AdmissionJob> m_queue;
    std::vector<std::thread> m_workers;
    bool m_stopping = false;
};

} // namespace ct111admission

#endif

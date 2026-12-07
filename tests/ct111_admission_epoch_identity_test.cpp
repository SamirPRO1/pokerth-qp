#include "ct111admissionepoch.h"
#include "ct111admissionasync.h"

#include <cassert>
#include <atomic>
#include <cstdlib>
#include <string>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <unistd.h>

int main()
{
    {
        std::mutex mutex;
        std::condition_variable ready;
        bool started = false;
        bool releaseWork = false;
        bool cancelDone = false;
        ct111admission::WorkerPool pool(
            1, 1,
            [&](ct111admission::AdmissionJob &job, ct111admission::AdmissionResult &,
                std::function<bool(std::function<bool()>)> enqueueCancel) {
                if (job.sessionId != 1)
                    return;
                {
                    std::unique_lock<std::mutex> lock(mutex);
                    started = true;
                    ready.notify_all();
                    ready.wait(lock, [&] { return releaseWork; });
                }
                const bool queued = enqueueCancel([&] {
                    std::lock_guard<std::mutex> lock(mutex);
                    cancelDone = true;
                    ready.notify_all();
                    return true;
                });
                assert(queued);
            },
            [](ct111admission::AdmissionResult &&) {});

        ct111admission::AdmissionJob first;
        first.sessionId = 1;
        first.deadline = ct111admission::Clock::now() + std::chrono::seconds(5);
        assert(pool.Submit(std::move(first)));
        {
            std::unique_lock<std::mutex> lock(mutex);
            assert(ready.wait_for(lock, std::chrono::seconds(2), [&] { return started; }));
        }
        ct111admission::AdmissionJob queued;
        queued.sessionId = 2;
        queued.deadline = ct111admission::Clock::now() + std::chrono::seconds(5);
        assert(pool.Submit(std::move(queued)));
        ct111admission::AdmissionJob overflow;
        overflow.sessionId = 3;
        overflow.deadline = ct111admission::Clock::now() + std::chrono::seconds(5);
        assert(!pool.Submit(std::move(overflow)));
        {
            std::lock_guard<std::mutex> lock(mutex);
            releaseWork = true;
        }
        ready.notify_all();
        {
            std::unique_lock<std::mutex> lock(mutex);
            assert(ready.wait_for(lock, std::chrono::seconds(2), [&] { return cancelDone; }));
        }
        pool.Stop();
    }

    {
        ct111admission::CancellationLane lane(1);
        assert(lane.Reserve());
        bool reservation = true;
        std::atomic<unsigned> attempts{0};
        std::mutex mutex;
        std::condition_variable ready;
        bool completed = false;
        assert(lane.Enqueue(reservation, [&] {
            const unsigned count = ++attempts;
            if (count < 4)
                return false;
            {
                std::lock_guard<std::mutex> lock(mutex);
                completed = true;
            }
            ready.notify_all();
            return true;
        }));
        assert(!reservation);
        {
            std::unique_lock<std::mutex> lock(mutex);
            assert(ready.wait_for(lock, std::chrono::seconds(2), [&] { return completed; }));
        }
        lane.StopAndDrain();
        assert(attempts.load() == 4);
    }

    {
        ct111admission::CancellationLane lane(1);
        assert(lane.Reserve());
        bool reservation = true;
        std::atomic<unsigned> attempts{0};
        std::mutex mutex;
        std::condition_variable ready;
        bool entered = false;
        assert(lane.Enqueue(reservation, [&] {
            ++attempts;
            {
                std::lock_guard<std::mutex> lock(mutex);
                entered = true;
            }
            ready.notify_all();
            return false;
        }));
        {
            std::unique_lock<std::mutex> lock(mutex);
            assert(ready.wait_for(lock, std::chrono::seconds(2), [&] { return entered; }));
        }
        lane.StopAndDrain();
        assert(attempts.load() <= 2);
    }

    char directory[] = "/tmp/ct111-attempt-identity-XXXXXX";
    assert(mkdtemp(directory) != nullptr);
    const std::string lockPath = std::string(directory) + "/owner.lock";
    {
        ct111admission::EpochLock owner;
        owner.Acquire(lockPath);
        assert(owner.IsHeld());
        const auto first = owner.NewAttemptIdentity();
        const auto second = owner.NewAttemptIdentity();
        assert(first.generation == 1);
        assert(second.generation == 2);
        assert(first.id != second.id);
        assert(ct111admission::EpochLock::Hex(first.id).size() == 32);
        assert(ct111admission::EpochLock::Hex(second.id).size() == 32);
    }
    assert(unlink(lockPath.c_str()) == 0);
    assert(rmdir(directory) == 0);
    return 0;
}

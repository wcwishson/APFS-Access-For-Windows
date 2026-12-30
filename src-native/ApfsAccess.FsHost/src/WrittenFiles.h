#pragma once

#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>

// After the last program closes a file, Windows may keep what it knows about it: its contents and
// the virus scanner's verdict. Without that every single open waits about 20 ms for a new scan.
// A file that was written is different: right after closing, this thread makes Windows hand over
// its contents and forget it. Ejecting waits until nothing is left here.
template <class File>
class WrittenFiles
{
public:
    using Files = std::set<std::pair<File, std::wstring>>; // the file and, for a named stream, its name
    using HandOver = std::function<bool(const Files&)>;    // false: try these again

    ~WrittenFiles() { Stop(); }

    void Start(HandOver hand_over)
    {
        Stop();
        hand_over_ = std::move(hand_over);
        stop_ = false;
        thread_ = std::thread([this] { Run(); });
    }

    void Note(File file, std::wstring stream)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!thread_.joinable() || stop_) return;
            waiting_.emplace(std::move(file), std::move(stream));
        }
        changed_.notify_all();
    }

    bool WaitUntilEmpty(std::chrono::seconds limit)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return changed_.wait_for(lock, limit, [&] { return waiting_.empty() && !busy_; });
    }

    void Stop()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stop_ = true;
        }
        changed_.notify_all();
        if (thread_.joinable()) thread_.join();
    }

private:
    void Run()
    {
        std::unique_lock<std::mutex> lock(mutex_);
        while (!stop_)
        {
            if (waiting_.empty())
            {
                changed_.wait(lock);
                continue;
            }
            auto files = std::exchange(waiting_, {});
            busy_ = true;
            lock.unlock();
            const bool done = hand_over_(files);
            lock.lock();
            if (!done)
            {
                waiting_.merge(files);
                changed_.wait_for(lock, std::chrono::milliseconds(2), [&] { return stop_; });
            }
            busy_ = false;
            changed_.notify_all();
        }
    }

    HandOver hand_over_;
    std::mutex mutex_;
    std::condition_variable changed_;
    Files waiting_;
    bool busy_ = false;
    bool stop_ = false;
    std::thread thread_;
};

#pragma once
#include <atomic>
#include <csignal>

using namespace std;

// флаг остановки по SIGTERM или SIGINT, общий для всех потоков
class StopFlag{
private:
    // atomic, потому что пишет один поток, а читают все
    atomic<bool> stopped;
    sigset_t signals;

public:
    StopFlag();
    void Block();
    void WaitForSignal();
    bool IsSet() const;
};

#pragma once
#include <atomic>
#include <csignal>

using namespace std;

class StopFlag{
private:
    atomic<bool> stopped;
    sigset_t signals;

public:
    StopFlag();
    void Block();
    void WaitForSignal();
    bool IsSet() const;
};

#pragma once
#include <atomic>

using namespace std;

class StopFlag{
private:
    static atomic<bool> stopped;
    static void OnSignal(int signal);

public:
    static void Install();
    static bool IsSet();
};

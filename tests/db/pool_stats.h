#pragma once
#include <mutex>

using namespace std;

class PoolStats{
private:
    mutex statsMutex;
    int active{0};
    int maxActive{0};
    int done{0};
    int errors{0};

public:
    void Enter();
    void Leave(bool isOk);
    int MaxActive();
    int Done();
    int Errors();
};

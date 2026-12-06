#pragma once
#include <cstdint>
#include <map>
#include <mutex>

using namespace std;

class TakenJobs{
private:
    mutex takenMutex;
    map<uint32_t, int> times;

public:
    void Add(uint32_t jobId);
    int Unique();
    int Repeated();
};

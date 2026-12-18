#pragma once
#include <cstdint>

using namespace std;

// подписчик на прогресс разбора (паттерн Observer)
class ProgressObserver{
public:
    virtual ~ProgressObserver(){}
    virtual void Update(int percent, uint32_t records) = 0;
};

#pragma once
#include <cstdint>

using namespace std;

class ProgressObserver{
public:
    virtual ~ProgressObserver(){}
    virtual void Update(int percent, uint32_t records) = 0;
};

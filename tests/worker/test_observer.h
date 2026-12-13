#pragma once
#include "progress/progress_observer.h"

using namespace std;

class TestObserver : public ProgressObserver{
private:
    int calls;
    int lastPercent;

public:
    TestObserver() : calls(0), lastPercent(0){}
    void Update(int percent, uint32_t) override{
        ++calls;
        lastPercent = percent;
    }
    int Calls() const{
        return calls;
    }
    int LastPercent() const{
        return lastPercent;
    }
};

#pragma once

using namespace std;

class ProgressObserver{
public:
    virtual ~ProgressObserver(){}
    virtual void Update(int percent, long long records) = 0;
};

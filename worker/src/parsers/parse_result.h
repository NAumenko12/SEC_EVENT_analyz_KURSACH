#pragma once
#include <vector>
#include "model/event.h"
#include "progress/progress_observer.h"

using namespace std;

class ParseResult{
private:
    vector<Event> events;
    vector<ProgressObserver*> observers;
    long long records;
    long long fileSize;
    int lastPercent;
    void Notify(int percent);

public:
    explicit ParseResult(long long fileSize);
    void Attach(ProgressObserver* observer);
    void CountRecord(long long position);
    void AddEvent(const Event& event);
    const vector<Event>& Events() const;
    long long Records() const;
};

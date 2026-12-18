#pragma once
#include <cstdint>
#include <vector>
#include "model/event.h"
#include "progress/progress_observer.h"

using namespace std;

// события, найденные при разборе, и подсчёт прогресса
class ParseResult{
private:
    vector<Event> events;
    vector<ProgressObserver*> observers;
    uint32_t records;
    int32_t fileSize;
    int lastPercent;
    void Notify(int percent);

public:
    explicit ParseResult(int32_t fileSize);
    void Attach(ProgressObserver* observer);
    void CountRecord(int32_t position);
    void AddEvent(const Event& event);
    const vector<Event>& Events() const;
    uint32_t Records() const;
};

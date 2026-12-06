#include "parse_result.h"

ParseResult::ParseResult(long long fileSize) : records(0), fileSize(fileSize), lastPercent(0){}

void ParseResult::Attach(ProgressObserver* observer){
    observers.push_back(observer);
}

void ParseResult::Notify(int percent){
    for (size_t i = 0; i < observers.size(); ++i){
        observers[i]->Update(percent, records);
    }
}

void ParseResult::CountRecord(long long position){
    ++records;
    if (fileSize <= 0){
        return;
    }
    if (position < 0 || position > fileSize){
        position = fileSize;
    }
    int percent = int(position * 90 / fileSize);
    if (percent > lastPercent){
        lastPercent = percent;
        Notify(percent);
    }
}

void ParseResult::AddEvent(const Event& event){
    events.push_back(event);
}

const vector<Event>& ParseResult::Events() const{
    return events;
}

long long ParseResult::Records() const{
    return records;
}

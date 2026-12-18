#include "parse_result.h"

ParseResult::ParseResult(int32_t fileSize) : records(0), fileSize(fileSize), lastPercent(0){}

void ParseResult::Attach(ProgressObserver* observer){
    observers.push_back(observer);
}

void ParseResult::Notify(int percent){
    for (size_t i = 0; i < observers.size(); ++i){
        observers[i]->Update(percent, records);
    }
}

void ParseResult::CountRecord(int32_t position){
    ++records;
    if (fileSize <= 0){
        return;
    }
    if (position < 0 || position > fileSize){
        position = fileSize;
    }
    // разбор занимает 0–90 %, остальное правила и сохранение
    int percent = int(position * 90 / fileSize);
    // сообщаем только при смене процента, чтобы не писать в базу на каждой строке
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

uint32_t ParseResult::Records() const{
    return records;
}

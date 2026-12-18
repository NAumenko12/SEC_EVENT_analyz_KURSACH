#pragma once
#include <cstdint>
#include <string>

using namespace std;

// перевод дат журналов в секунды UTC и обратно в текст ISO 8601
class TimeText{
public:
    int64_t Seconds(int year, int month, int day, int hour, int minute, int second) const;
    int64_t Now() const;
    int CurrentYear() const;
    int MonthNumber(const string& name) const;
    string Iso(int64_t micros) const;
};

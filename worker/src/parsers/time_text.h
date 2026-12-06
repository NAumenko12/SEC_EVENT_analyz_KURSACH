#pragma once
#include <string>

using namespace std;

class TimeText{
public:
    static long long Seconds(int year, int month, int day, int hour, int minute, int second);
    static long long Now();
    static int CurrentYear();
    static int MonthNumber(const string& name);
    static string Iso(long long micros);
};

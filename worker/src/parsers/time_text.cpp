#include "time_text.h"
#include <ctime>

long long TimeText::Seconds(int year, int month, int day, int hour, int minute, int second){
    tm moment = {};
    moment.tm_year = year - 1900;
    moment.tm_mon = month - 1;
    moment.tm_mday = day;
    moment.tm_hour = hour;
    moment.tm_min = minute;
    moment.tm_sec = second;
    return timegm(&moment);
}

long long TimeText::Now(){
    return time(nullptr);
}

int TimeText::CurrentYear(){
    time_t now = time(nullptr);
    tm moment = {};
    gmtime_r(&now, &moment);
    return moment.tm_year + 1900;
}

int TimeText::MonthNumber(const string& name){
    string months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    for (int i = 0; i < 12; ++i){
        if (months[i] == name){
            return i + 1;
        }
    }
    return 0;
}

string TimeText::Iso(long long micros){
    time_t seconds = time_t(micros / 1000000);
    long long rest = micros % 1000000;
    tm moment = {};
    gmtime_r(&seconds, &moment);
    char text[32];
    strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%S", &moment);
    string result = text;
    if (rest > 0){
        string fraction = to_string(rest);
        result += "." + string(6 - fraction.size(), '0') + fraction;
    }
    return result + "Z";
}

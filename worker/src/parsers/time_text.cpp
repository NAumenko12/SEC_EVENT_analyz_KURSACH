#include "time_text.h"
#include <ctime>

int64_t TimeText::Seconds(int year, int month, int day, int hour, int minute, int second) const{
    tm moment = {};
    moment.tm_year = year - 1900;
    moment.tm_mon = month - 1;
    moment.tm_mday = day;
    moment.tm_hour = hour;
    moment.tm_min = minute;
    moment.tm_sec = second;
    // timegm считает время как UTC, без часового пояса сервера
    return int64_t(timegm(&moment));
}

int64_t TimeText::Now() const{
    return int64_t(time(nullptr));
}

int TimeText::CurrentYear() const{
    time_t now = time(nullptr);
    tm moment = {};
    gmtime_r(&now, &moment);
    return moment.tm_year + 1900;
}

int TimeText::MonthNumber(const string& name) const{
    string months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    for (int i = 0; i < 12; ++i){
        if (months[i] == name){
            return i + 1;
        }
    }
    return 0;
}

string TimeText::Iso(int64_t micros) const{
    time_t seconds = time_t(micros / 1000000);
    int64_t rest = micros % 1000000;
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

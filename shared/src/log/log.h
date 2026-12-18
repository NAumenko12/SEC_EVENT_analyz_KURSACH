#pragma once
#include <mutex>
#include <string>

using namespace std;

// журнал программы, строки уходят в stderr, а оттуда в journald
class Log{
private:
    mutex writeMutex;
    Log(const Log& other);
    Log& operator=(const Log& other);

public:
    Log();
    void Write(const string& text);
};

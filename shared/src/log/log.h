#pragma once
#include <mutex>
#include <string>

using namespace std;

class Log{
private:
    mutex writeMutex;
    Log();
    Log(const Log& other);
    Log& operator=(const Log& other);

public:
    static Log& Instance();
    void Write(const string& text);
};

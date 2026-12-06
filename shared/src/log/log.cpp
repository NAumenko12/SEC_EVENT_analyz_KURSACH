#include "log.h"
#include <iostream>

Log::Log(){}

Log& Log::Instance(){
    static Log log;
    return log;
}

void Log::Write(const string& text){
    lock_guard<mutex> lock(writeMutex);
    cerr << text << '\n';
}

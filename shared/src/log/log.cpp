#include "log.h"
#include <iostream>

Log::Log(){}

void Log::Write(const string& text){
    lock_guard<mutex> lock(writeMutex);
    cerr << text << '\n';
}

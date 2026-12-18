#include "log.h"
#include <iostream>

Log::Log(){}

void Log::Write(const string& text){
    // мьютекс, чтобы строки из разных потоков не перемешались
    lock_guard<mutex> lock(writeMutex);
    cerr << text << '\n';
}

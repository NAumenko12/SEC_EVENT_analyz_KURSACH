#include "stop_flag.h"
#include <csignal>

atomic<bool> StopFlag::stopped(false);

void StopFlag::OnSignal(int){
    stopped = true;
}

void StopFlag::Install(){
    signal(SIGINT, OnSignal);
    signal(SIGTERM, OnSignal);
}

bool StopFlag::IsSet(){
    return stopped;
}

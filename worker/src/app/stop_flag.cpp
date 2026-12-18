#include "stop_flag.h"
#include <pthread.h>

StopFlag::StopFlag() : stopped(false){
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
}

void StopFlag::Block(){
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);
}

void StopFlag::WaitForSignal(){
    int received = 0;
    // главный поток спит здесь, пока systemd не пришлёт сигнал
    sigwait(&signals, &received);
    stopped = true;
}

bool StopFlag::IsSet() const{
    return stopped;
}

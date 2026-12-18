#include <iostream>
#include <stdexcept>
#include "app/worker_application.h"

using namespace std;

// точка входа worker, ошибка запуска уходит в журнал и программа завершается с кодом 1
int main(){
    try{
        WorkerApplication application;
        return application.Run();
    } catch (const exception& error){
        cerr << "Worker не запущен: " << error.what() << '\n';
        return 1;
    }
}

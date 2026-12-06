#include <iostream>
#include <stdexcept>
#include "app/worker_application.h"

using namespace std;

int main(){
    try{
        WorkerApplication application;
        return application.Run();
    } catch (const exception& error){
        cerr << "Worker не запущен: " << error.what() << '\n';
        return 1;
    }
}

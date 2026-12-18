#include <iostream>
#include <stdexcept>
#include "app/server_application.h"

using namespace std;

// точка входа, ошибка запуска уходит в журнал и программа завершается с кодом 1
int main(){
    try{
        ServerApplication application;
        return application.Run();
    } catch (const exception& error){
        cerr << "Сервер не запущен: " << error.what() << '\n';
        return 1;
    }
}

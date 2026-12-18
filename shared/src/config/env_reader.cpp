#include "env_reader.h"
#include <cstdlib>
#include <stdexcept>

string EnvReader::Text(const char* key) const{
    const char* value = getenv(key);
    // пустая или отсутствующая переменная это ошибка запуска, значений по умолчанию нет
    if (value == nullptr || value[0] == '\0'){
        throw runtime_error(string("Не задана переменная окружения ") + key);
    }
    return value;
}

int EnvReader::Number(const char* key, int max) const{
    string text = Text(key);
    int number = 0;
    for (char curChar : text){
        if (curChar < '0' || curChar > '9' || number > max){
            throw runtime_error(string(key) + " должен быть числом от 1 до " + to_string(max));
        }
        number = number * 10 + (curChar - '0');
    }
    // число строго от 1 до max, чтобы опечатка в настройке не запустила программу
    if (number < 1 || number > max){
        throw runtime_error(string(key) + " должен быть числом от 1 до " + to_string(max));
    }
    return number;
}


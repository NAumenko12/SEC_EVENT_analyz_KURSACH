#pragma once
#include <string>

using namespace std;

// чтение переменных окружения, все настройки программ берутся только отсюда
class EnvReader{
public:
    string Text(const char* key) const;
    int Number(const char* key, int max) const;
};

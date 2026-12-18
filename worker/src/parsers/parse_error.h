#pragma once
#include <stdexcept>
#include <string>

using namespace std;

// ошибка в загруженном файле, её текст видит пользователь
class ParseError : public runtime_error{
public:
    explicit ParseError(const string& message) : runtime_error(message){}
};

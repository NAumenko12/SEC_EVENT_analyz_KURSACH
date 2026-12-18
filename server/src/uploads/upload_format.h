#pragma once
#include <string>

using namespace std;

// быстрая проверка формата при загрузке (паттерн Strategy), полную делает обработчик
class UploadFormat{
public:
    virtual ~UploadFormat(){}
    virtual void Check(const string& extension, const string& content) const = 0;
};

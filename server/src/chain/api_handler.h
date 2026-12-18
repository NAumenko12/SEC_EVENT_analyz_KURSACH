#pragma once
#include "http/api_context.h"

using namespace std;

// звено цепочки обработчиков (паттерн Chain of Responsibility)
class ApiHandler{
private:
    ApiHandler* next;

protected:
    // передать запрос следующему звену, если оно есть
    void Pass(ApiContext& context) const;

public:
    ApiHandler();
    virtual ~ApiHandler(){}
    void SetNext(ApiHandler* next);
    virtual void Handle(ApiContext& context) const = 0;
};

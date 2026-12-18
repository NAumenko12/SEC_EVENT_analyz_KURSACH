#pragma once
#include "http/api_context.h"

using namespace std;

// команда одного адреса API (паттерн Command)
class ApiCommand{
public:
    virtual ~ApiCommand(){}
    // const, потому что один объект команды вызывается из всех потоков
    virtual void Execute(ApiContext& context) const = 0;
};

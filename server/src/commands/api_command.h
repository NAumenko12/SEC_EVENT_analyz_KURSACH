#pragma once
#include "http/api_context.h"

using namespace std;

class ApiCommand{
public:
    virtual ~ApiCommand(){}
    virtual void Execute(ApiContext& context) const = 0;
};

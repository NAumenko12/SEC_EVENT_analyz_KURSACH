#pragma once
#include "http/api_context.h"

using namespace std;

class ApiHandler{
private:
    ApiHandler* next;

protected:
    void Pass(ApiContext& context) const;

public:
    ApiHandler();
    virtual ~ApiHandler(){}
    void SetNext(ApiHandler* next);
    virtual void Handle(ApiContext& context) const = 0;
};

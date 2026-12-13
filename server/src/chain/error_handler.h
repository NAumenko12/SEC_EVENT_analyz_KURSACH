#pragma once
#include "api_handler.h"
#include "log/log.h"

using namespace std;

class ErrorHandler : public ApiHandler{
private:
    Log& log;

public:
    explicit ErrorHandler(Log& log);
    void Handle(ApiContext& context) const override;
};

#pragma once
#include "api_handler.h"

using namespace std;

class ErrorHandler : public ApiHandler{
public:
    void Handle(ApiContext& context) const override;
};

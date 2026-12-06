#pragma once
#include "api_handler.h"

using namespace std;

class CorsHandler : public ApiHandler{
public:
    void AddHeaders(ApiContext& context) const;
    void Handle(ApiContext& context) const override;
};

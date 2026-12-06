#pragma once
#include "api_handler.h"
#include "auth/crypto.h"

using namespace std;

class AuthHandler : public ApiHandler{
private:
    const Crypto& crypto;

public:
    explicit AuthHandler(const Crypto& crypto);
    void Handle(ApiContext& context) const override;
};

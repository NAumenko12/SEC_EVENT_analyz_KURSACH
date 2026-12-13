#pragma once
#include "api_handler.h"
#include "log/log.h"

using namespace std;

class AuditHandler : public ApiHandler{
private:
    Log& log;
    string Now() const;
    bool IsWorthWriting(const ApiContext& context) const;

public:
    explicit AuditHandler(Log& log);
    void Handle(ApiContext& context) const override;
};

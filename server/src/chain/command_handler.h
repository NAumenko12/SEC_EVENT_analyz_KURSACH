#pragma once
#include "api_handler.h"
#include "commands/api_command.h"

using namespace std;

// последнее звено цепочки, выполняет команду адреса
class CommandHandler : public ApiHandler{
private:
    const ApiCommand& command;

public:
    explicit CommandHandler(const ApiCommand& command);
    void Handle(ApiContext& context) const override;
};

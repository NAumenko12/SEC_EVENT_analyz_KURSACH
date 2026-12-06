#include "command_handler.h"

CommandHandler::CommandHandler(const ApiCommand& command) : command(command){}

void CommandHandler::Handle(ApiContext& context) const{
    command.Execute(context);
}

#include "me_command.h"

void MeCommand::Execute(ApiContext& context) const{
    context.Send(200, {{"user", mapper.FromUser(context.CurrentUser())}});
}

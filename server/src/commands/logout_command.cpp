#include "logout_command.h"
#include "store/session_store.h"

void LogoutCommand::Execute(ApiContext& context) const{
    SessionStore(context.Db()).Delete(context.TokenHash());
    context.SendEmpty(204);
}

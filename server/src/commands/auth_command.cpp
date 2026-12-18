#include "auth_command.h"
#include "http/api_error.h"
#include "store/session_store.h"

AuthCommand::AuthCommand(const Crypto& crypto) : crypto(crypto){}

string AuthCommand::TextField(const json& body, const string& name) const{
    if (!body.contains(name) || !body[name].is_string()){
        throw ApiError(400, "Некорректное поле " + name);
    }
    return body[name].get<string>();
}

void AuthCommand::SendSession(ApiContext& context, const User& user, int status) const{
    // клиенту отдаём токен, а в базу пишем только его хеш
    string token = crypto.RandomHex(32);
    string tokenHash = crypto.TokenHash(token);
    SessionStore(context.Db()).Create(user.Id(), tokenHash);
    context.SetUser(user, tokenHash);
    context.Send(status, {{"token", token}, {"user", mapper.FromUser(user)}});
}

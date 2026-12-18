#include "auth_handler.h"
#include "http/api_error.h"
#include "store/session_store.h"

AuthHandler::AuthHandler(const Crypto& crypto) : crypto(crypto){}

void AuthHandler::Handle(ApiContext& context) const{
    string header = context.Header("Authorization");
    string prefix = "Bearer ";
    if (header.rfind(prefix, 0) != 0){
        throw ApiError(401, "Требуется авторизация");
    }
    // в базе лежит SHA-256 токена, поэтому ищем по хешу
    string tokenHash = crypto.TokenHash(header.substr(prefix.size()));
    User user;
    if (tokenHash.empty() || !SessionStore(context.Db()).FindUser(tokenHash, user)){
        throw ApiError(401, "Требуется авторизация");
    }
    context.SetUser(user, tokenHash);
    Pass(context);
}

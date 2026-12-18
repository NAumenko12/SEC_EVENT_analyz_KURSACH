#include "login_command.h"
#include "http/api_error.h"
#include "store/session_store.h"
#include "store/user_store.h"

LoginCommand::LoginCommand(const Crypto& crypto) : AuthCommand(crypto){}

void LoginCommand::Execute(ApiContext& context) const{
    json body = context.BodyJson(4096);
    string login = validator.Login(TextField(body, "login"));
    string password = TextField(body, "password");
    User user;
    bool isFound = password.size() <= 128 && UserStore(context.Db()).FindForLogin(login, user);
    // если пользователя нет, проверяем фиктивный хеш, чтобы время ответа было одинаковым
    string hash = isFound ? user.PasswordHash() : crypto.DummyHash();
    bool isMatch = crypto.CheckPassword(hash, password);
    if (!isFound || !isMatch){
        throw ApiError(401, "Неверное имя пользователя или пароль");
    }
    // заодно удаляем просроченные сессии
    SessionStore(context.Db()).DeleteExpired();
    SendSession(context, user, 200);
}

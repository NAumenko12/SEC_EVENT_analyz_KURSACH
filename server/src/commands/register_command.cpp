#include "register_command.h"
#include "database/db_error.h"
#include "http/api_error.h"
#include "store/user_store.h"

RegisterCommand::RegisterCommand(const Crypto& crypto) : AuthCommand(crypto){}

void RegisterCommand::Execute(ApiContext& context) const{
    json body = context.BodyJson(4096);
    string username = validator.Username(TextField(body, "username"));
    string email = validator.Email(TextField(body, "email"));
    string password = TextField(body, "password");
    validator.CheckPassword(password);
    User user;
    try{
        user = UserStore(context.Db()).Create(username, email, crypto.HashPassword(password));
    } catch (const DbError& error){
        // повтор имени или почты ловит UNIQUE в базе, отвечаем 409
        if (!error.IsDuplicate()){
            throw;
        }
        throw ApiError(409, "Пользователь с таким именем или адресом почты уже существует");
    }
    SendSession(context, user, 201);
}

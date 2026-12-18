#include "user_validator.h"
#include "http/api_error.h"

bool UserValidator::IsNameChar(char curChar) const{
    return (curChar >= 'a' && curChar <= 'z') || (curChar >= 'A' && curChar <= 'Z') || (curChar >= '0' && curChar <= '9') || curChar == '_' || curChar == '-' || curChar == '.';
}

string UserValidator::Lower(const string& text) const{
    string lower = text;
    for (char& curChar : lower){
        if (curChar >= 'A' && curChar <= 'Z'){
            curChar = char(curChar - 'A' + 'a');
        }
    }
    return lower;
}

string UserValidator::Username(const string& username) const{
    if (username.size() < 3 || username.size() > 32){
        throw ApiError(400, "Имя пользователя должно содержать от 3 до 32 символов");
    }
    for (char curChar : username){
        if (!IsNameChar(curChar)){
            throw ApiError(400, "В имени пользователя допустимы только латинские буквы, цифры и _.-");
        }
    }
    return Lower(username);
}

string UserValidator::Email(const string& email) const{
    size_t at = email.find('@');
    bool isOk = email.size() <= 254 && at != string::npos && at > 0 && email.find('@', at + 1) == string::npos && email.find('.', at + 1) != string::npos && email.back() != '.';
    for (char curChar : email){
        if ((unsigned char)curChar <= ' '){
            isOk = false;
        }
    }
    if (!isOk){
        throw ApiError(400, "Некорректный адрес электронной почты");
    }
    return Lower(email);
}

void UserValidator::CheckPassword(const string& password) const{
    // от 15 символов по NIST, не больше 128 чтобы не нагружать хеширование
    if (password.size() < 15 || password.size() > 128){
        throw ApiError(400, "Пароль должен содержать от 15 до 128 символов");
    }
    if (password.find('\0') != string::npos){
        throw ApiError(400, "Пароль содержит недопустимый символ");
    }
}

string UserValidator::Login(const string& login) const{
    // тот же ответ, что при неверном пароле, чтобы не выдать, есть ли пользователь
    if (login.empty() || login.size() > 254){
        throw ApiError(401, "Неверное имя пользователя или пароль");
    }
    return Lower(login);
}

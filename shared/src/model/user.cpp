#include "user.h"

User::User() : id(0){}

User::User(uint32_t id, const string& username, const string& email, const string& role)
    : id(id), username(username), email(email), role(role){}

void User::SetPasswordHash(const string& hash){
    passwordHash = hash;
}

uint32_t User::Id() const{
    return id;
}

const string& User::Username() const{
    return username;
}

const string& User::Email() const{
    return email;
}

const string& User::Role() const{
    return role;
}

const string& User::PasswordHash() const{
    return passwordHash;
}

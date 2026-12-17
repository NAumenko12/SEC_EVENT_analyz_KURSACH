#include <filesystem>
#include <iostream>
#include "api_client.h"
#include "../check.h"

using namespace std;

const string PASSWORD = "test-only-long-password";

string User(const string& name, const string& email, const string& password){
    return json({{"username", name}, {"email", email}, {"password", password}}).dump();
}

string Login(const string& login, const string& password){
    return json({{"login", login}, {"password", password}}).dump();
}

void TestRegister(ApiClient& api){
    Check(api.Get("/api/health", "") == 200, "GET /api/health отвечает 200");
    Check(api.Get("/api/source-types", "") == 200 && api.Body().size() == 4, "4 типа источников");
    Check(api.Post("/api/auth/register", "", User("Alice", "Alice@Example.test", PASSWORD)) == 201, "регистрация: 201");
    Check(api.Body()["token"].get<string>().size() == 64, "выдан токен из 64 символов");
    Check(api.Body()["user"]["username"] == "alice" && !api.Body()["user"].contains("id"), "имя в нижнем регистре, id наружу не выдаётся");
    Check(api.Post("/api/auth/register", "", User("alice", "other@example.test", PASSWORD)) == 409, "повторное имя: 409");
    Check(api.Post("/api/auth/register", "", User("bob", "bob@mail.test", "short")) == 400, "короткий пароль: 400");
    Check(api.Post("/api/auth/register", "", "{not json") == 400, "сломанный JSON: 400");
}

void TestLogin(ApiClient& api){
    Check(api.Post("/api/auth/login", "", Login("ALICE@example.test", PASSWORD)) == 200, "вход по почте в любом регистре");
    string token = api.Body()["token"];
    Check(api.Post("/api/auth/login", "", Login("alice", "wrong-password")) == 401, "неверный пароль: 401");
    string message = api.Body()["message"];
    Check(api.Post("/api/auth/login", "", Login("nobody", PASSWORD)) == 401 && api.Body()["message"] == message,
          "неизвестный логин: тот же ответ, что и при неверном пароле");
    Check(api.Get("/api/auth/me", token) == 200 && api.Body()["user"]["username"] == "alice", "GET /api/auth/me с токеном");
    Check(api.Get("/api/auth/me", "") == 401, "без токена: 401");
    Check(api.Get("/api/auth/me", string(64, '0')) == 401, "чужой токен: 401");
    Check(api.Post("/api/auth/logout", token, "") == 204, "выход: 204");
    Check(api.Get("/api/auth/me", token) == 401, "после выхода токен не действует");
}

int main(){
    try{
        ApiClient api((filesystem::temp_directory_path() / "sea_auth_test").string());
        TestRegister(api);
        TestLogin(api);
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}

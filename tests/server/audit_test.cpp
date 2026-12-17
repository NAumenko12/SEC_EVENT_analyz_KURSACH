#include <filesystem>
#include <iostream>
#include <sstream>
#include "api_client.h"
#include "../check.h"

using namespace std;

void TestAudit(ApiClient& api, const stringstream& journal){
    string body = json({{"username", "auditor"}, {"email", "auditor@example.test"}, {"password", "audit-only-password"}}).dump();
    api.Post("/api/auth/register", "", body);
    string token = api.Body()["token"];
    Check(journal.str().find("| 127.0.0.1 | auditor | POST /api/auth/register | 201") != string::npos, "регистрация записана в журнал");
    api.Post("/api/auth/login", "", json({{"login", "auditor"}, {"password", "wrong-password"}}).dump(), "203.0.113.42");
    Check(journal.str().find("| 203.0.113.42 | - | POST /api/auth/login | 401") != string::npos, "неудачный вход: адрес из X-Real-IP, код 401");
    size_t size = journal.str().size();
    api.Get("/api/auth/me", token);
    Check(journal.str().size() == size, "обычный просмотр не записывается");
    api.Get("/api/jobs/1", token);
    Check(journal.str().find("| auditor | GET /api/jobs/1 | 404") != string::npos, "попытка открыть чужое задание записана");
    Check(journal.str().find("ДЕЙСТВИЕ 20") == 0 && journal.str().find(" UTC |") != string::npos, "у записи есть время UTC");
    Check(journal.str().find("audit-only-password") == string::npos && journal.str().find("wrong-password") == string::npos,
          "пароли в журнал не попадают");
}

int main(){
    stringstream journal;
    streambuf* screen = cerr.rdbuf(journal.rdbuf());
    int status = 0;
    try{
        ApiClient api((filesystem::temp_directory_path() / "sea_audit_test").string());
        TestAudit(api, journal);
    } catch (const exception& error){
        cout << error.what() << '\n';
        status = 1;
    }
    cerr.rdbuf(screen);
    return status;
}

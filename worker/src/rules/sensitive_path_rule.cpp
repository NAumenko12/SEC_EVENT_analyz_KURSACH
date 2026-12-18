#include "sensitive_path_rule.h"

SensitivePathRule::SensitivePathRule() : paths({"/.env", "/.git", "/wp-admin", "/phpmyadmin", "/backup"}){}

bool SensitivePathRule::Accepts(const Event& event) const{
    if (event.Type() != "web_request" || event.SourceIp().empty()){
        return false;
    }
    string path = event.Detail("path");
    for (size_t i = 0; i < paths.size(); ++i){
        // путь начинается с одного из служебных
        if (path.rfind(paths[i], 0) == 0){
            return true;
        }
    }
    return false;
}

string SensitivePathRule::Key(const Event& event) const{
    return event.SourceIp();
}

string SensitivePathRule::Describe(const string& key, int count, const Rule&) const{
    return "Запросов к служебным путям (/.env, /.git/, /wp-admin, /phpmyadmin, /backup) с адреса " + key +
           ": " + to_string(count);
}

#include "db_config.h"
#include <cstdlib>

DbConfig::DbConfig(){
    host = ReadEnv("DATABASE_HOST", "127.0.0.1");
    port = ReadEnv("DATABASE_PORT", "5433");
    name = ReadEnv("DATABASE_NAME", "sec_event_anal");
    user = ReadEnv("DATABASE_USER", "sea_admin");
    password = ReadEnv("DATABASE_PASSWORD", "sea_local_development");
}

string DbConfig::ReadEnv(const char* key, const string& fallback) const{
    const char* value = getenv(key);
    if (value == nullptr || value[0] == '\0'){
        return fallback;
    }
    return value;
}

string DbConfig::Quote(const string& value) const{
    string quoted = "'";
    for (char curChar : value){
        if (curChar == '\'' || curChar == '\\'){
            quoted.push_back('\\');
        }
        quoted.push_back(curChar);
    }
    quoted.push_back('\'');
    return quoted;
}

string DbConfig::ConnInfo() const{
    return "host=" + Quote(host) + " port=" + Quote(port) + " dbname=" + Quote(name) + " user=" + Quote(user) + " password=" + Quote(password);
}

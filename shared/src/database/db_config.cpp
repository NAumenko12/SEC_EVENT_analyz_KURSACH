#include "db_config.h"
#include "config/env_reader.h"

DbConfig::DbConfig(){
    EnvReader env;
    host = env.Text("DATABASE_HOST");
    port = env.Text("DATABASE_PORT");
    name = env.Text("DATABASE_NAME");
    user = env.Text("DATABASE_USER");
    password = env.Text("DATABASE_PASSWORD");
}

string DbConfig::Quote(const string& value) const{
    string quoted = "'";
    for (char curChar : value){
        // экранируем кавычки и обратную косую черту, чтобы пароль не сломал строку подключения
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

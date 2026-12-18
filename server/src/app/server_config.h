#pragma once
#include <string>

using namespace std;

// настройки сервера из переменных окружения, в коде значений нет
class ServerConfig{
private:
    string host;
    int port;
    string uploadDirectory;
    string queryDirectory;
    int threads;
    int connections;
    int uploadDailyMegabytes;

public:
    ServerConfig();
    const string& Host() const;
    int Port() const;
    const string& UploadDirectory() const;
    const string& QueryDirectory() const;
    int Threads() const;
    int Connections() const;
    int UploadDailyMegabytes() const;
};

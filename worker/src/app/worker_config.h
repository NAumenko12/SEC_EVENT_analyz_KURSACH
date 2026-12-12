#pragma once
#include <string>

using namespace std;

class WorkerConfig{
private:
    string uploadDirectory;
    string queryDirectory;
    int threads;

public:
    WorkerConfig();
    const string& UploadDirectory() const;
    const string& QueryDirectory() const;
    int Threads() const;
};

#pragma once
#include <string>

using namespace std;

// загруженный файл, имя от пользователя и содержимое
class UploadedFile{
private:
    string filename;
    string content;

public:
    UploadedFile(const string& filename, const string& content);
    const string& Filename() const;
    const string& Content() const;
};

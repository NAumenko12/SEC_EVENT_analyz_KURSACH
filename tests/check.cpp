#include "check.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

void Check(bool isOk, const string& text){
    if (!isOk){
        throw runtime_error("ОШИБКА: " + text);
    }
    cout << "OK: " << text << '\n';
}

string ReadFile(const string& path){
    ifstream file(path, ios::binary);
    if (!file){
        throw runtime_error("Нет файла " + path);
    }
    return string(istreambuf_iterator<char>(file), {});
}

string WriteTemp(const string& name, const string& text){
    string path = (filesystem::temp_directory_path() / name).string();
    ofstream(path, ios::binary) << text;
    return path;
}

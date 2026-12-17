#pragma once
#include <string>

using namespace std;

void Check(bool isOk, const string& text);
string ReadFile(const string& path);
string WriteTemp(const string& name, const string& text);

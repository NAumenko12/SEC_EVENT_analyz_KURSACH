#pragma once
#include <string>

using namespace std;

class UploadFormat{
public:
    virtual ~UploadFormat(){}
    virtual void Check(const string& extension, const string& content) const = 0;
};

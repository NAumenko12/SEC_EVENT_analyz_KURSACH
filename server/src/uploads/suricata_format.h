#pragma once
#include "upload_format.h"

using namespace std;

class SuricataFormat : public UploadFormat{
public:
    void Check(const string& extension, const string& content) const override;
};

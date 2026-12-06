#include "uploaded_file.h"

UploadedFile::UploadedFile(const string& filename, const string& content)
    : filename(filename), content(content){}

const string& UploadedFile::Filename() const{
    return filename;
}

const string& UploadedFile::Content() const{
    return content;
}

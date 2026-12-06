#include "source_type.h"

SourceType::SourceType(const string& code, const string& name, const string& description)
    : code(code), name(name), description(description){}

const string& SourceType::Code() const{
    return code;
}

const string& SourceType::Name() const{
    return name;
}

const string& SourceType::Description() const{
    return description;
}

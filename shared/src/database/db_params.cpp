#include "db_params.h"

void DbParams::Add(const string& value){
    values.push_back(value);
    nulls.push_back(false);
}

void DbParams::Add(uint32_t value){
    Add(to_string(value));
}

void DbParams::AddNull(){
    values.push_back("");
    nulls.push_back(true);
}

void DbParams::AddOptional(const string& value){
    if (value.empty()){
        AddNull();
    } else {
        Add(value);
    }
}

int DbParams::Count() const{
    return int(values.size());
}

vector<const char*> DbParams::Pointers() const{
    vector<const char*> pointers;
    for (size_t i = 0; i < values.size(); ++i){
        // nullptr libpq понимает как NULL в базе
        pointers.push_back(nulls[i] ? nullptr : values[i].c_str());
    }
    return pointers;
}

#include "api_handler.h"

ApiHandler::ApiHandler() : next(nullptr){}

void ApiHandler::SetNext(ApiHandler* next){
    this->next = next;
}

void ApiHandler::Pass(ApiContext& context) const{
    if (next != nullptr){
        next->Handle(context);
    }
}

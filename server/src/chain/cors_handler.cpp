#include "cors_handler.h"

void CorsHandler::AddHeaders(ApiContext& context) const{
    string origin = context.Header("Origin");
    if (origin != "http://127.0.0.1:5173" && origin != "http://localhost:5173"){
        return;
    }
    context.AddHeader("Access-Control-Allow-Origin", origin);
    context.AddHeader("Vary", "Origin");
    context.AddHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
    context.AddHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
}

void CorsHandler::Handle(ApiContext& context) const{
    AddHeaders(context);
    if (context.Method() == "OPTIONS"){
        context.SendEmpty(204);
        return;
    }
    Pass(context);
}

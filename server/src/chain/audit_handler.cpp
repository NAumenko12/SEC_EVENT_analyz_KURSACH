#include "audit_handler.h"
#include <ctime>

AuditHandler::AuditHandler(Log& log) : log(log){}

string AuditHandler::Now() const{
    time_t now = time(nullptr);
    tm parts = {};
    gmtime_r(&now, &parts);
    char text[32];
    strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S UTC", &parts);
    return text;
}

bool AuditHandler::IsWorthWriting(const ApiContext& context) const{
    // пишем только POST и ошибки, опрос прогресса журнал не засоряет
    return context.Method() == "POST" || context.Status() >= 400;
}

void AuditHandler::Handle(ApiContext& context) const{
    // сначала выполняем весь запрос, чтобы знать пользователя и код ответа
    Pass(context);
    if (!IsWorthWriting(context)){
        return;
    }
    string user = context.CurrentUser().Username().empty() ? "-" : context.CurrentUser().Username();
    log.Write("ДЕЙСТВИЕ " + Now() + " | " + context.ClientIp() + " | " + user + " | " + context.Method() + " " + context.Path() + " | " + to_string(context.Status()));
}

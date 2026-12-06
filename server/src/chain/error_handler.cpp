#include "error_handler.h"
#include "log/log.h"
#include "database/db_error.h"
#include "http/api_error.h"

void ErrorHandler::Handle(ApiContext& context) const{
    try{
        Pass(context);
    } catch (const ApiError& error){
        context.Send(error.Status(), {{"message", error.what()}});
    } catch (const DbError& error){
        Log::Instance().Write("Ошибка базы данных: " + string(error.what()));
        context.Send(503, {{"message", "База данных недоступна, попробуйте позже"}});
    } catch (const exception& error){
        Log::Instance().Write("Ошибка сервера: " + string(error.what()));
        context.Send(500, {{"message", "Внутренняя ошибка сервера"}});
    }
}

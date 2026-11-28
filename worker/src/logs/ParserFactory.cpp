#include "ParserFactory.h"

#include "AuthLogParser.h"

#include <memory>
#include <stdexcept>

using namespace std;

unique_ptr<EventParser> createParser(const string& sourceTypeCode) {
    if (sourceTypeCode == "auth_log") {
        return make_unique<AuthLogParser>();
    }
    throw invalid_argument(
        "Парсер для типа источника " + sourceTypeCode + " ещё не реализован");
}

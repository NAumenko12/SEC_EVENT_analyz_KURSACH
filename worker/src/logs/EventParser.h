#pragma once

#include "NormalizedEvent.h"

#include <cstdint>
#include <optional>
#include <string_view>

using namespace std;

class EventParser {
public:
    virtual ~EventParser() = default;
    virtual optional<NormalizedEvent> parseLine(string_view line, uint64_t lineNumber) const = 0;
};

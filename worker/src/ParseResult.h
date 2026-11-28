#pragma once

#include "NormalizedEvent.h"

#include <cstdint>
#include <vector>

using namespace std;

class ParseResult {
public:
    uint64_t processedRecords{};
    vector<NormalizedEvent> events;
};

#pragma once

#include "EventParser.h"

#include <memory>
#include <string>

using namespace std;

unique_ptr<EventParser> createParser(const string& sourceTypeCode);

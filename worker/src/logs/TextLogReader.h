#pragma once

#include "EventParser.h"
#include "ParseResult.h"

#include <filesystem>

using namespace std;

ParseResult parseTextLog(const filesystem::path& path, const EventParser& parser);

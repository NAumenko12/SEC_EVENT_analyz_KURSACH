#pragma once
#include "json.hpp"
#include "model/capture_summary.h"
#include "model/event.h"
#include "model/finding.h"
#include "model/job.h"
#include "model/source_type.h"
#include "model/user.h"

using namespace std;
using json = nlohmann::json;

// перевод объектов в JSON, формат ответов API собран в одном месте
class JsonMapper{
private:
    json TextOrNull(const string& text) const;

public:
    json FromUser(const User& user) const;
    json FromSourceType(const SourceType& type) const;
    json FromHistoryJob(const Job& job) const;
    json FromJob(const Job& job) const;
    json FromCapture(const CaptureSummary& capture) const;
    json FromFinding(const Finding& finding) const;
    json FromEvent(const Event& event) const;
};

#include "detector.h"
#include "critical_alert_rule.h"
#include "horizontal_scan_rule.h"
#include "http_error_rule.h"
#include "icmp_sweep_rule.h"
#include "port_scan_rule.h"
#include "repeated_alerts_rule.h"
#include "sensitive_path_rule.h"
#include "ssh_brute_force_rule.h"
#include "syn_flood_rule.h"
#include "udp_scan_rule.h"
#include "web_scanning_rule.h"

Detector::Detector(){
    rules["SSH_BRUTE_FORCE"] = make_unique<SshBruteForceRule>();
    rules["SENSITIVE_PATH_PROBING"] = make_unique<SensitivePathRule>();
    rules["WEB_SCANNING"] = make_unique<WebScanningRule>();
    rules["HIGH_HTTP_ERROR_RATE"] = make_unique<HttpErrorRule>();
    rules["PORT_SCAN"] = make_unique<PortScanRule>();
    rules["HORIZONTAL_SCAN"] = make_unique<HorizontalScanRule>();
    rules["ICMP_SWEEP"] = make_unique<IcmpSweepRule>();
    rules["UDP_SCAN"] = make_unique<UdpScanRule>();
    rules["SYN_FLOOD"] = make_unique<SynFloodRule>();
    rules["CRITICAL_SURICATA_ALERT"] = make_unique<CriticalAlertRule>();
    rules["REPEATED_SURICATA_ALERTS"] = make_unique<RepeatedAlertsRule>();
}

vector<NewFinding> Detector::Run(const vector<Rule>& settings, const vector<Event>& events) const{
    vector<NewFinding> findings;
    for (size_t i = 0; i < settings.size(); ++i){
        auto rule = rules.find(settings[i].Code());
        // правило есть в базе, но нет в коде, просто пропускаем
        if (rule == rules.end()){
            continue;
        }
        vector<NewFinding> found = rule->second->Check(settings[i], events);
        findings.insert(findings.end(), found.begin(), found.end());
    }
    return findings;
}

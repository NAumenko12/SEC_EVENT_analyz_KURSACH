SELECT f.id, r.name AS title, r.fk_severity_code AS severity, f.description, f.source_ip,
       r.recommendation, iso_time(min(e.occurred_at)) AS first_seen,
       iso_time(max(e.occurred_at)) AS last_seen, count(e.id) AS related_events
FROM findings f
JOIN analysis_jobs j ON j.id = f.fk_job_id
JOIN detection_rules r ON r.id = f.fk_rule_id
JOIN severity_levels s ON s.code = r.fk_severity_code
LEFT JOIN finding_events fe ON fe.fk_finding_id = f.id
LEFT JOIN events e ON e.id = fe.fk_event_id
WHERE f.fk_job_id = $1 AND j.fk_user_id = $2
GROUP BY f.id, r.name, r.fk_severity_code, f.description, f.source_ip, r.recommendation, s.severity_rank
ORDER BY s.severity_rank DESC, f.id;

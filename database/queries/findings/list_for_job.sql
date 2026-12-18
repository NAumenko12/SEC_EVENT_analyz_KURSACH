-- находки для отчёта, число событий и первое и последнее время считаются через finding_events
SELECT f.id_finding, r.name AS title, s.code AS severity, f.description, f.source_ip,
       r.recommendation, iso_time(min(e.occurred_at)) AS first_seen,
       iso_time(max(e.occurred_at)) AS last_seen, count(e.id_event) AS related_events
FROM findings f
JOIN analysis_jobs j ON j.id_job = f.fk_id_job
JOIN detection_rules r ON r.id_rule = f.fk_id_rule
JOIN severity_levels s ON s.id_severity = r.fk_id_severity
LEFT JOIN finding_events fe ON fe.fk_id_finding = f.id_finding
LEFT JOIN events e ON e.id_event = fe.fk_id_event
WHERE f.fk_id_job = $1 AND j.fk_id_user = $2
GROUP BY f.id_finding, r.name, s.code, f.description, f.source_ip, r.recommendation, s.severity_rank
ORDER BY s.severity_rank DESC, f.id_finding;

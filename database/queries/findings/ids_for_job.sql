-- id находок задания в порядке отчёта, сначала самые опасные
SELECT f.id_finding
FROM findings f
JOIN analysis_jobs j ON j.id_job = f.fk_id_job
JOIN detection_rules r ON r.id_rule = f.fk_id_rule
JOIN severity_levels s ON s.id_severity = r.fk_id_severity
WHERE f.fk_id_job = $1 AND j.fk_id_user = $2
ORDER BY s.severity_rank DESC, f.id_finding;

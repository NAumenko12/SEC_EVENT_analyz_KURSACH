SELECT f.id
FROM findings f
JOIN analysis_jobs j ON j.id = f.fk_job_id
JOIN detection_rules r ON r.id = f.fk_rule_id
JOIN severity_levels s ON s.code = r.fk_severity_code
WHERE f.fk_job_id = $1 AND j.fk_user_id = $2
ORDER BY s.severity_rank DESC, f.id;

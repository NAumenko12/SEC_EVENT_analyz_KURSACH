SELECT iso_time(e.occurred_at) AS occurred_at, e.fk_event_type_code AS type,
       e.fk_severity_code AS severity, e.source_ip, e.destination_ip, e.message,
       e.source_line_number AS line_number
FROM events e
JOIN analysis_jobs j ON j.id = e.fk_job_id
WHERE e.fk_job_id = $1 AND j.fk_user_id = $2 AND e.source_line_number > $3
ORDER BY e.source_line_number
LIMIT $4;

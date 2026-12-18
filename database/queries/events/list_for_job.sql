-- события задания страницами, условие fk_id_user не даёт читать чужие задания
SELECT iso_time(e.occurred_at) AS occurred_at, t.code AS type, s.code AS severity,
       e.source_ip, e.destination_ip, e.message, e.source_line_number AS line_number
FROM events e
JOIN analysis_jobs j ON j.id_job = e.fk_id_job
JOIN event_types t ON t.id_event_type = e.fk_id_event_type
JOIN severity_levels s ON s.id_severity = e.fk_id_severity
WHERE e.fk_id_job = $1 AND j.fk_id_user = $2 AND e.source_line_number > $3
ORDER BY e.source_line_number
LIMIT $4;

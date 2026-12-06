SELECT e.id, iso_time(e.occurred_at) AS occurred_at, e.fk_event_type_code AS type,
       e.fk_severity_code AS severity, host(e.source_ip) AS source_ip,
       host(e.destination_ip) AS destination_ip, e.message,
       e.source_line_number AS line_number
FROM events e
JOIN analysis_jobs j ON j.id = e.fk_job_id
JOIN uploads u ON u.id = j.fk_upload_id
WHERE e.fk_job_id = $1 AND u.fk_user_id = $2 AND e.id > $3 AND ($4::integer = 0 OR EXISTS (
      SELECT 1 FROM finding_events fe
      WHERE fe.fk_event_id = e.id AND fe.fk_finding_id = $4::integer))
ORDER BY e.id
LIMIT $5;

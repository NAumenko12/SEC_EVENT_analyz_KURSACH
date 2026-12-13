WITH numbered_findings AS (
    SELECT f.id, row_number() OVER (ORDER BY s.severity_rank DESC, f.id) AS finding_number
    FROM findings f
    JOIN detection_rules r ON r.id = f.fk_rule_id
    JOIN severity_levels s ON s.code = r.fk_severity_code
    WHERE f.fk_job_id = $1
)
SELECT iso_time(e.occurred_at) AS occurred_at, e.fk_event_type_code AS type,
       e.fk_severity_code AS severity, e.source_ip, e.destination_ip, e.message,
       e.source_line_number AS line_number
FROM events e
JOIN analysis_jobs j ON j.id = e.fk_job_id
WHERE e.fk_job_id = $1 AND j.fk_user_id = $2 AND e.source_line_number > $3 AND ($4::integer = 0 OR EXISTS (
      SELECT 1 FROM finding_events fe
      JOIN numbered_findings n ON n.id = fe.fk_finding_id
      WHERE fe.fk_event_id = e.id AND n.finding_number = $4::integer))
ORDER BY e.source_line_number
LIMIT $5;

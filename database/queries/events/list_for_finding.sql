SELECT iso_time(e.occurred_at) AS occurred_at, e.fk_event_type_code AS type,
       e.fk_severity_code AS severity, e.source_ip, e.destination_ip, e.message,
       e.source_line_number AS line_number
FROM events e
JOIN finding_events fe ON fe.fk_event_id = e.id
WHERE fe.fk_finding_id = $1 AND e.source_line_number > $2
ORDER BY e.source_line_number
LIMIT $3;

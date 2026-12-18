-- события одной находки страницами, курсор это номер строки файла
SELECT iso_time(e.occurred_at) AS occurred_at, t.code AS type, s.code AS severity,
       e.source_ip, e.destination_ip, e.message, e.source_line_number AS line_number
FROM events e
JOIN finding_events fe ON fe.fk_id_event = e.id_event
JOIN event_types t ON t.id_event_type = e.fk_id_event_type
JOIN severity_levels s ON s.id_severity = e.fk_id_severity
WHERE fe.fk_id_finding = $1 AND e.source_line_number > $2
ORDER BY e.source_line_number
LIMIT $3;

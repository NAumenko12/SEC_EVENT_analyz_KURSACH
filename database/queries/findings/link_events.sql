-- связываем находку с её событиями по номерам строк одним запросом
INSERT INTO finding_events (fk_id_finding, fk_id_event)
SELECT $1, id_event
FROM events
WHERE fk_id_job = $2 AND source_line_number = ANY($3::integer[]);

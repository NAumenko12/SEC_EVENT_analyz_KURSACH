INSERT INTO finding_events (fk_finding_id, fk_event_id)
SELECT $1, id
FROM events
WHERE fk_job_id = $2 AND source_line_number = ANY($3::integer[]);

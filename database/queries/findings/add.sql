WITH new_finding AS (
    INSERT INTO findings (fk_rule_id, fk_job_id, source_ip, destination_ip, description)
    VALUES ($2, $1, $3, $4, $5)
    RETURNING id
), links AS (
    INSERT INTO finding_events (fk_finding_id, fk_event_id)
    SELECT new_finding.id, e.id
    FROM new_finding
    JOIN events e ON e.fk_job_id = $1 AND e.source_line_number = ANY($6::integer[])
)
SELECT id FROM new_finding;

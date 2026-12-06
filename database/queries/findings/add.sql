WITH new_finding AS (
    INSERT INTO findings (fk_rule_id, fk_job_id, source_ip, destination_ip, description)
    VALUES ($2, $1, $3, $4, $5)
    RETURNING id
), links AS (
    INSERT INTO finding_events (fk_finding_id, fk_event_id)
    SELECT new_finding.id, e.id
    FROM new_finding
    JOIN events e ON e.fk_job_id = $1
    WHERE e.source_line_number IN (
        SELECT value::bigint FROM jsonb_array_elements_text($6::jsonb))
    RETURNING id
)
SELECT new_finding.id, (SELECT count(*) FROM links) AS linked
FROM new_finding;

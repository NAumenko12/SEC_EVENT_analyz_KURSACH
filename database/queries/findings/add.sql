INSERT INTO findings (fk_rule_id, fk_job_id, source_ip, destination_ip, description)
VALUES ($1, $2, $3, $4, $5)
RETURNING id;

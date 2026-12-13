INSERT INTO events (fk_job_id, fk_event_type_code, fk_severity_code, fk_outcome_code, occurred_at,
                    source_ip, destination_ip, source_port, destination_port, protocol,
                    capture_truncated, username, message, source_line_number)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14);

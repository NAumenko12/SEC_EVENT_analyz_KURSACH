INSERT INTO events (fk_job_id, fk_event_type_code, fk_severity_code, fk_outcome_code,
                    occurred_at, source_ip, destination_ip, source_port, destination_port,
                    protocol, capture_truncated, hostname, username, process_name,
                    message, raw_event, source_line_number)
SELECT $1::integer, r.type, r.severity, r.outcome, r.occurred_at, r.source_ip, r.destination_ip,
       r.source_port, r.destination_port, r.protocol, r.truncated, r.hostname,
       r.username, r.process, r.message, r.raw, r.line
FROM jsonb_to_recordset($2::jsonb) AS r(
    type TEXT, severity TEXT, outcome TEXT, occurred_at TIMESTAMPTZ,
    source_ip INET, destination_ip INET, source_port INTEGER, destination_port INTEGER,
    protocol TEXT, truncated BOOLEAN, hostname TEXT, username TEXT, process TEXT,
    message TEXT, raw TEXT, line BIGINT
);

SELECT protocol, capture_truncated, count(*) AS total
FROM events
WHERE fk_job_id = $1 AND fk_event_type_code = 'network_packet'
GROUP BY protocol, capture_truncated;

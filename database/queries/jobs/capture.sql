SELECT count(*) AS packets, iso_time(min(occurred_at)) AS first_packet,
       iso_time(max(occurred_at)) AS last_packet
FROM events
WHERE fk_job_id = $1 AND fk_event_type_code = 'network_packet';

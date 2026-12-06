SELECT count(*) AS packets,
       count(*) FILTER (WHERE protocol = 'tcp') AS tcp,
       count(*) FILTER (WHERE protocol = 'udp') AS udp,
       count(*) FILTER (WHERE capture_truncated) AS truncated,
       iso_time(min(occurred_at)) AS first_packet,
       iso_time(max(occurred_at)) AS last_packet
FROM events
WHERE fk_job_id = $1 AND fk_event_type_code = 'network_packet';

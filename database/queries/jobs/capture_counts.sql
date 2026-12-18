-- пакеты pcap по протоколам и обрезанным пакетам
SELECT e.protocol, e.capture_truncated, count(*) AS total
FROM events e
JOIN event_types t ON t.id_event_type = e.fk_id_event_type
WHERE e.fk_id_job = $1 AND t.code = 'network_packet'
GROUP BY e.protocol, e.capture_truncated;

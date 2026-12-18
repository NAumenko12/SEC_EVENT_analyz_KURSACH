-- сводка по pcap, сколько пакетов и время первого и последнего
SELECT count(*) AS packets, iso_time(min(e.occurred_at)) AS first_packet,
       iso_time(max(e.occurred_at)) AS last_packet
FROM events e
JOIN event_types t ON t.id_event_type = e.fk_id_event_type
WHERE e.fk_id_job = $1 AND t.code = 'network_packet';

SELECT id, code, threshold_value, time_window_seconds
FROM detection_rules
WHERE fk_source_type_code = $1
ORDER BY id;

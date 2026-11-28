BEGIN;

ALTER TABLE events ADD COLUMN IF NOT EXISTS capture_truncated BOOLEAN;

INSERT INTO detection_rules (
    fk_source_type_code, fk_severity_code, code, name, description,
    threshold_value, time_window_seconds, recommendation
)
VALUES
    ('pcap', 'medium', 'SYN_FLOOD', 'Возможный SYN-флуд',
     'Всплеск пакетов TCP SYN на один IP-адрес и порт назначения',
     30, 10, 'Сравнить частоту входящих SYN с обычной нагрузкой и проверить состояние сервиса.'),
    ('pcap', 'medium', 'HORIZONTAL_SCAN', 'Горизонтальное сканирование',
     'Один источник посылает TCP SYN на один порт разных узлов',
     15, 30, 'Проверить, связан ли источник с разрешённой инвентаризацией сети.'),
    ('pcap', 'medium', 'ICMP_SWEEP', 'Поиск устройств по ICMP',
     'Один источник отправляет запросы ICMP Echo на разные адреса',
     10, 30, 'Проверить источник и назначение запросов. Запрос не доказывает, что узел ответил.'),
    ('pcap', 'medium', 'UDP_SCAN', 'UDP-сканирование',
     'Запросы к разным UDP-портам одного узла с ответами ICMP «порт недоступен»',
     5, 30, 'Проверить, не является ли серия запросов частью штатной диагностики.'),
    ('suricata_eve', 'high', 'REPEATED_SURICATA_ALERTS', 'Серия срабатываний Suricata',
     'Несколько срабатываний IDS с одного адреса',
     5, 60, 'Проверить сигнатуры и связанные события.')
ON CONFLICT (code) DO NOTHING;

COMMIT;

-- 14 таблиц 6 справочников и 8 таблиц с данными.
BEGIN;

CREATE TABLE user_roles (
    id_role INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE source_types (
    id_source_type INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL
);

CREATE TABLE job_statuses (
    id_status INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE severity_levels (
    id_severity INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    severity_rank INTEGER NOT NULL UNIQUE,

    CONSTRAINT chk_severity_levels_rank CHECK (severity_rank BETWEEN 0 AND 4)
);

CREATE TABLE event_outcomes (
    id_outcome INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE event_types (
    id_event_type INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_source_type INTEGER NOT NULL REFERENCES source_types(id_source_type),
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE users (
    id_user INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_role INTEGER NOT NULL REFERENCES user_roles(id_role),
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,

    CONSTRAINT chk_users_username CHECK (username = lower(username) AND length(username) BETWEEN 3 AND 32),
    CONSTRAINT chk_users_email CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
    CONSTRAINT chk_users_password_hash CHECK (length(password_hash) > 0)
);

CREATE TABLE user_sessions (
    id_session INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_user INTEGER NOT NULL REFERENCES users(id_user) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,

    CONSTRAINT chk_user_sessions_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE analysis_jobs (
    id_job INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_user INTEGER NOT NULL REFERENCES users(id_user) ON DELETE CASCADE,
    user_job_number INTEGER NOT NULL,
    fk_id_source_type INTEGER NOT NULL REFERENCES source_types(id_source_type),
    fk_id_status INTEGER NOT NULL REFERENCES job_statuses(id_status),
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    progress_percent INTEGER NOT NULL DEFAULT 0,
    processed_records INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,

    CONSTRAINT chk_analysis_jobs_original_filename CHECK (length(original_filename) BETWEEN 1 AND 255),
    CONSTRAINT chk_analysis_jobs_stored_filename CHECK (length(stored_filename) > 0),
    CONSTRAINT chk_analysis_jobs_size CHECK (size_bytes > 0),
    CONSTRAINT chk_analysis_jobs_sha256 CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_analysis_jobs_user_number CHECK (user_job_number > 0),
    CONSTRAINT chk_analysis_jobs_progress CHECK (progress_percent BETWEEN 0 AND 100),
    CONSTRAINT chk_analysis_jobs_processed CHECK (processed_records >= 0),
    CONSTRAINT uq_analysis_jobs_user_number UNIQUE (fk_id_user, user_job_number)
);

CREATE TABLE job_status_history (
    id_history INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_job INTEGER NOT NULL REFERENCES analysis_jobs(id_job) ON DELETE CASCADE,
    fk_id_status INTEGER NOT NULL REFERENCES job_statuses(id_status),
    message TEXT,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE detection_rules (
    id_rule INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_source_type INTEGER NOT NULL REFERENCES source_types(id_source_type),
    fk_id_severity INTEGER NOT NULL REFERENCES severity_levels(id_severity),
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    threshold_value INTEGER NOT NULL,
    time_window_seconds INTEGER,
    recommendation TEXT NOT NULL,

    CONSTRAINT chk_detection_rules_code CHECK (code ~ '^[A-Z0-9_]+$'),
    CONSTRAINT chk_detection_rules_threshold CHECK (threshold_value > 0),
    CONSTRAINT chk_detection_rules_window CHECK (time_window_seconds IS NULL OR time_window_seconds > 0)
);

CREATE TABLE events (
    id_event INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_job INTEGER NOT NULL REFERENCES analysis_jobs(id_job) ON DELETE CASCADE,
    fk_id_event_type INTEGER NOT NULL REFERENCES event_types(id_event_type),
    fk_id_severity INTEGER NOT NULL REFERENCES severity_levels(id_severity),
    fk_id_outcome INTEGER REFERENCES event_outcomes(id_outcome),
    occurred_at TIMESTAMPTZ NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    protocol TEXT,
    capture_truncated BOOLEAN,
    username TEXT,
    message TEXT,
    source_line_number INTEGER NOT NULL,

    CONSTRAINT chk_events_source_port CHECK (source_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_events_destination_port CHECK (destination_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_events_line_number CHECK (source_line_number > 0),
    CONSTRAINT uq_events_job_line UNIQUE (fk_id_job, source_line_number)
);

CREATE TABLE findings (
    id_finding INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_id_rule INTEGER NOT NULL REFERENCES detection_rules(id_rule),
    fk_id_job INTEGER NOT NULL REFERENCES analysis_jobs(id_job) ON DELETE CASCADE,
    source_ip TEXT,
    destination_ip TEXT,
    description TEXT NOT NULL,

    CONSTRAINT chk_findings_description CHECK (length(trim(description)) > 0)
);

CREATE TABLE finding_events (
    fk_id_finding INTEGER NOT NULL REFERENCES findings(id_finding) ON DELETE CASCADE,
    fk_id_event INTEGER NOT NULL REFERENCES events(id_event) ON DELETE CASCADE,

    PRIMARY KEY (fk_id_finding, fk_id_event)
);

CREATE FUNCTION iso_time(moment TIMESTAMPTZ) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$
    SELECT to_char(moment AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
$$;

CREATE FUNCTION log_job_status() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    INSERT INTO job_status_history (fk_id_job, fk_id_status, message)
    VALUES (NEW.id_job, NEW.fk_id_status, NEW.error_message);
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_analysis_jobs_status
AFTER INSERT OR UPDATE OF fk_id_status ON analysis_jobs
FOR EACH ROW EXECUTE FUNCTION log_job_status();

INSERT INTO user_roles (code, name) VALUES
    ('user', 'Пользователь'),
    ('admin', 'Администратор');

INSERT INTO source_types (code, name, description) VALUES
    ('auth_log', 'Журнал SSH (auth.log)', 'Журнал аутентификации Linux: входы по SSH и sudo'),
    ('nginx_access', 'Журнал Nginx (access.log)', 'Журнал HTTP-запросов веб-сервера Nginx'),
    ('suricata_eve', 'Журнал Suricata (eve.json)', 'Журнал срабатываний системы обнаружения вторжений Suricata'),
    ('pcap', 'Захват трафика (PCAP)', 'Файл с перехваченными сетевыми пакетами');

INSERT INTO job_statuses (code, name) VALUES
    ('queued', 'Ожидает обработки'),
    ('processing', 'Анализируется'),
    ('completed', 'Завершено'),
    ('failed', 'Ошибка');

INSERT INTO severity_levels (code, name, severity_rank) VALUES
    ('info', 'Информация', 0),
    ('low', 'Низкий', 1),
    ('medium', 'Средний', 2),
    ('high', 'Высокий', 3),
    ('critical', 'Критический', 4);

INSERT INTO event_outcomes (code, name) VALUES
    ('success', 'Успешно'),
    ('failure', 'Неуспешно');

INSERT INTO event_types (fk_id_source_type, code, name, description)
SELECT (SELECT id_source_type FROM source_types WHERE code = v.source), v.code, v.name, v.description
FROM (VALUES
    ('failed_ssh_login', 'auth_log', 'Неудачный вход по SSH', 'Неверный пароль или ключ при входе по SSH'),
    ('invalid_user_login', 'auth_log', 'Вход неизвестного пользователя', 'Попытка входа под несуществующим именем'),
    ('successful_ssh_login', 'auth_log', 'Успешный вход по SSH', 'Пользователь вошёл по SSH'),
    ('sudo_command', 'auth_log', 'Команда sudo', 'Запуск команды с правами администратора'),
    ('web_request', 'nginx_access', 'HTTP-запрос', 'Запрос к веб-серверу из журнала Nginx'),
    ('ids_alert', 'suricata_eve', 'Срабатывание Suricata', 'Запись типа alert из журнала Suricata'),
    ('network_packet', 'pcap', 'Сетевой пакет', 'Пакет из файла захвата трафика')
) AS v(code, source, name, description);


INSERT INTO detection_rules (fk_id_source_type, fk_id_severity, code, name, description,
                             threshold_value, time_window_seconds, recommendation)
SELECT (SELECT id_source_type FROM source_types WHERE code = v.source),
       (SELECT id_severity FROM severity_levels WHERE code = v.severity),
       v.code, v.name, v.description, v.threshold, v.time_window, v.recommendation
FROM (VALUES
    ('auth_log', 'high', 'SSH_BRUTE_FORCE', 'Перебор пароля',
     'Не менее 10 неудачных входов по SSH с одного IP-адреса за 120 с',
     10, 120, 'Проверить источник соединений и при подтверждении атаки ограничить доступ с этого IP-адреса.'),

    ('nginx_access', 'medium', 'SENSITIVE_PATH_PROBING', 'Обращение к служебным путям',
     'Хотя бы один запрос к служебному пути: /.env, /.git/, /wp-admin, /phpmyadmin, /backup',
     1, NULL, 'Проверить IP-адрес и убедиться, что служебные файлы недоступны извне.'),

    ('nginx_access', 'medium', 'WEB_SCANNING', 'Веб-сканирование',
     'Не менее 20 разных путей от одного IP-адреса за 60 с',
     20, 60, 'Проверить запросы источника и при необходимости ограничить частоту запросов.'),

    ('nginx_access', 'medium', 'HIGH_HTTP_ERROR_RATE', 'Много ошибок HTTP',
     'Не менее 30 ответов с кодом 400 и выше для одного IP-адреса за 60 с',
     30, 60, 'Проверить ошибки сервера и активность IP-адреса.'),

    ('pcap', 'high', 'PORT_SCAN', 'Сканирование портов',
     'Не менее 20 разных TCP-портов одного узла с одного адреса за 30 с',
     20, 30, 'Проверить источник трафика и ограничить сетевой доступ при подтверждении сканирования.'),

    ('pcap', 'medium', 'HORIZONTAL_SCAN', 'Горизонтальное сканирование',
     'Не менее 15 разных узлов на одном TCP-порту с одного адреса за 30 с',
     15, 30, 'Проверить, связан ли источник с разрешённой инвентаризацией сети.'),

    ('pcap', 'medium', 'ICMP_SWEEP', 'Поиск узлов по ICMP',
     'Запросы ICMP Echo к 10 и более разным адресам с одного адреса за 30 с',
     10, 30, 'Проверить источник и назначение запросов. Запрос не доказывает, что узел ответил.'),

    ('pcap', 'medium', 'UDP_SCAN', 'UDP-сканирование',
     'Не менее 5 UDP-портов одного узла, на которые пришёл ответ ICMP «порт недоступен», за 30 с',
     5, 30, 'Проверить, не является ли серия запросов частью штатной диагностики.'),

    ('pcap', 'medium', 'SYN_FLOOD', 'Возможный SYN-флуд',
     'Не менее 30 пакетов TCP SYN на один адрес и порт за 10 с',
     30, 10, 'Сравнить частоту входящих SYN с обычной нагрузкой и проверить состояние сервиса.'),

    ('suricata_eve', 'critical', 'CRITICAL_SURICATA_ALERT', 'Критическое срабатывание',
     'Срабатывание Suricata с уровнем важности 1 (наивысшим)',
     1, NULL, 'Изучить сигнатуру, связанные сетевые соединения и затронутые узлы.'),

    ('suricata_eve', 'high', 'REPEATED_SURICATA_ALERTS', 'Серия срабатываний',
     'Не менее 5 срабатываний Suricata с одного IP-адреса за 60 с',
     5, 60, 'Проверить сигнатуры и связанные события.')
) AS v(source, severity, code, name, description, threshold, time_window, recommendation);

COMMIT;

-- новая сессия на 7 дней, в базе хранится только хеш токена
INSERT INTO user_sessions (fk_id_user, token_hash, expires_at)
VALUES ($1, $2, now() + interval '7 days');

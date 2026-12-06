INSERT INTO user_sessions (fk_user_id, token_hash, expires_at)
VALUES ($1, $2, now() + interval '7 days');

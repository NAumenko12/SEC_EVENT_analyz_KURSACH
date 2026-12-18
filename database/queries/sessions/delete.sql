-- выход, удаляем сессию по хешу токена
DELETE FROM user_sessions
WHERE token_hash = $1;

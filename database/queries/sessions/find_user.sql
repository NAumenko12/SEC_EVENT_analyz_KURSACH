-- пользователь по хешу токена, если сессия ещё не истекла
SELECT u.id_user, u.username, u.email, r.code AS role, u.password_hash
FROM user_sessions s
JOIN users u ON u.id_user = s.fk_id_user
JOIN user_roles r ON r.id_role = u.fk_id_role
WHERE s.token_hash = $1 AND s.expires_at > now();

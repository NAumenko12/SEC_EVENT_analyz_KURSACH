SELECT u.id, u.username, u.email, u.fk_role_code AS role, u.password_hash
FROM user_sessions s
JOIN users u ON u.id = s.fk_user_id
WHERE s.token_hash = $1 AND s.expires_at > now();

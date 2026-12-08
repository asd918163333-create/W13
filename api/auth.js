const {
  getSql,
  ensureSchema,
  hashPassword,
  verifyPassword,
  getSessionUser,
  setSessionCookie,
  clearSessionCookie,
} = require('./_db');

module.exports = async function handler(req, res) {
  try {
    await ensureSchema();

    if (req.method === 'GET') {
      const user = getSessionUser(req);
      return res.status(200).json({
        user: user ? { id: user.id, email: user.email, name: user.name } : null,
      });
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: '不支援的請求方式' });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const { action, email, password, name } = body;

    if (action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const cleanEmail = String(email || '').trim().toLowerCase();
    const rawPassword = String(password || '');

    if (!cleanEmail || !rawPassword) {
      return res.status(400).json({ error: '請填寫電子信箱與密碼' });
    }

    const sql = getSql();

    if (action === 'register') {
      const cleanName = String(name || '').trim() || cleanEmail.split('@')[0];
      if (rawPassword.length < 6) {
        return res.status(400).json({ error: '密碼長度至少需要 6 個字元' });
      }

      const existing = await sql`SELECT id FROM users WHERE email = ${cleanEmail}`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '這個電子信箱已經註冊過了' });
      }

      const passwordHash = hashPassword(rawPassword);
      const inserted = await sql`
        INSERT INTO users (email, name, password_hash)
        VALUES (${cleanEmail}, ${cleanName}, ${passwordHash})
        RETURNING id, email, name
      `;
      const user = inserted[0];
      setSessionCookie(res, user);
      return res.status(201).json({ user });
    }

    if (action === 'login') {
      const rows = await sql`
        SELECT id, email, name, password_hash
        FROM users
        WHERE email = ${cleanEmail}
      `;
      if (rows.length === 0 || !verifyPassword(rawPassword, rows[0].password_hash)) {
        return res.status(401).json({ error: '帳號或密碼不正確' });
      }
      const user = { id: rows[0].id, email: rows[0].email, name: rows[0].name };
      setSessionCookie(res, user);
      return res.status(200).json({ user });
    }

    return res.status(400).json({ error: '無效的操作類型' });
  } catch (err) {
    console.error('Auth API error:', err);
    return res.status(500).json({ error: '伺服器發生錯誤，請稍後再試' });
  }
};

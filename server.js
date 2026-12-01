const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool, types } = require('pg');

// numeric -> number, bigint -> number
types.setTypeParser(1700, parseFloat);
types.setTypeParser(20, (v) => parseInt(v, 10));

const BOT_TOKEN = process.env.BOT_TOKEN || '';
const ADMIN_IDS = (process.env.ADMIN_IDS || '').split(',').map((s) => s.trim()).filter(Boolean);
const WEBAPP_URL = (process.env.WEBAPP_URL || '').replace(/\/$/, '');
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || 'change-this-secret';
const SHOP_NAME = process.env.SHOP_NAME || 'Mobile Shop';
const STATUSES = ['pending', 'confirmed', 'shipped', 'delivered', 'cancelled'];

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 3,
});

const app = express();
app.use(express.json({ limit: '3mb' }));

/* ---------------- helpers ---------------- */
const httpErr = (status, message) => Object.assign(new Error(message), { status });
const wrap = (fn) => (req, res) =>
  fn(req, res).catch((e) => {
    if (!e.status) console.error(e);
    res.status(e.status || 500).json({ error: e.status ? e.message : 'Server error' });
  });

async function tg(method, payload) {
  try {
    const r = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return await r.json();
  } catch (e) {
    console.error('tg error', e.message);
    return null;
  }
}

function verifyInitData(initData) {
  if (!initData || !BOT_TOKEN) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');
  const dcs = [...params.entries()]
    .map(([k, v]) => `${k}=${v}`)
    .sort()
    .join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  const calc = crypto.createHmac('sha256', secret).update(dcs).digest('hex');
  if (calc.length !== hash.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(hash))) return null;
  const authDate = parseInt(params.get('auth_date') || '0', 10);
  if (!authDate || Date.now() / 1000 - authDate > 86400 * 2) return null;
  try {
    return JSON.parse(params.get('user'));
  } catch {
    return null;
  }
}

/* ---------------- database ---------------- */
let ready = null;
function initDb() {
  if (!ready) {
    ready = pool
      .query(
        `CREATE TABLE IF NOT EXISTS products (
          id SERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          description TEXT DEFAULT '',
          price NUMERIC(12,2) NOT NULL DEFAULT 0,
          image TEXT DEFAULT '',
          category TEXT DEFAULT '',
          stock INTEGER NOT NULL DEFAULT 0,
          active BOOLEAN NOT NULL DEFAULT true,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS orders (
          id SERIAL PRIMARY KEY,
          user_id BIGINT NOT NULL,
          username TEXT DEFAULT '',
          customer_name TEXT NOT NULL,
          phone TEXT NOT NULL,
          address TEXT NOT NULL,
          note TEXT DEFAULT '',
          items JSONB NOT NULL,
          total NUMERIC(12,2) NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        CREATE INDEX IF NOT EXISTS orders_user_idx ON orders(user_id);`
      )
      .catch((e) => {
        ready = null;
        throw e;
      });
  }
  return ready;
}

/* ---------------- static page ---------------- */
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

/* ---------------- Telegram webhook ---------------- */
app.post('/api/webhook', async (req, res) => {
  if (req.get('x-telegram-bot-api-secret-token') !== WEBHOOK_SECRET) return res.sendStatus(403);
  const msg = req.body && req.body.message;
  if (msg && msg.text && msg.text.startsWith('/start')) {
    await tg('sendMessage', {
      chat_id: msg.chat.id,
      text: `Welcome to ${SHOP_NAME}! 📱\nTap the button below to browse phones and place an order.`,
      reply_markup: {
        inline_keyboard: [[{ text: '🛒 Open Shop', web_app: { url: WEBAPP_URL } }]],
      },
    });
  }
  res.sendStatus(200);
});

// Open this URL once in your browser after deploy:
// https://YOUR-APP.vercel.app/api/set-webhook?key=YOUR_WEBHOOK_SECRET
app.get('/api/set-webhook', async (req, res) => {
  if (req.query.key !== WEBHOOK_SECRET) return res.status(403).send('Forbidden');
  const r1 = await tg('setWebhook', {
    url: `${WEBAPP_URL}/api/webhook`,
    secret_token: WEBHOOK_SECRET,
    allowed_updates: ['message'],
  });
  const r2 = await tg('setChatMenuButton', {
    menu_button: { type: 'web_app', text: 'Shop', web_app: { url: WEBAPP_URL } },
  });
  res.json({ webhook: r1, menuButton: r2 });
});

/* ---------------- auth for the rest of /api ---------------- */
app.use(
  '/api',
  wrap(async (req, res, next) => {
    await initDb();
    const user = verifyInitData(req.get('x-init-data'));
    if (!user) throw httpErr(401, 'Please open this app from Telegram');
    req.user = user;
    req.isAdmin = ADMIN_IDS.includes(String(user.id));
    next();
  })
);
const adminOnly = (req, res, next) => (req.isAdmin ? next() : res.status(403).json({ error: 'Admin only' }));

/* ---------------- customer API ---------------- */
app.get('/api/me', (req, res) => res.json({ user: req.user, isAdmin: req.isAdmin, shop: SHOP_NAME }));

app.get(
  '/api/products',
  wrap(async (req, res) => {
    const { rows } = await pool.query('SELECT * FROM products WHERE active = true ORDER BY id DESC');
    res.json(rows);
  })
);

app.get(
  '/api/my-orders',
  wrap(async (req, res) => {
    const { rows } = await pool.query('SELECT * FROM orders WHERE user_id = $1 ORDER BY id DESC LIMIT 50', [
      req.user.id,
    ]);
    res.json(rows);
  })
);

app.post(
  '/api/orders',
  wrap(async (req, res) => {
    const b = req.body || {};
    const name = String(b.name || '').trim().slice(0, 100);
    const phone = String(b.phone || '').trim().slice(0, 30);
    const address = String(b.address || '').trim().slice(0, 300);
    const note = String(b.note || '').trim().slice(0, 300);
    if (!name || !phone || !address) throw httpErr(400, 'Name, phone and address are required');
    if (!Array.isArray(b.items) || !b.items.length || b.items.length > 50) throw httpErr(400, 'Cart is empty');

    const merged = {};
    for (const it of b.items) {
      const id = parseInt(it.id, 10);
      const qty = parseInt(it.qty, 10);
      if (!id || !qty || qty < 1 || qty > 99) throw httpErr(400, 'Invalid item');
      merged[id] = Math.min(99, (merged[id] || 0) + qty);
    }

    const client = await pool.connect();
    let order;
    try {
      await client.query('BEGIN');
      let total = 0;
      const lines = [];
      for (const id of Object.keys(merged).map(Number).sort((a, c) => a - c)) {
        const qty = merged[id];
        const { rows } = await client.query('SELECT * FROM products WHERE id=$1 AND active=true FOR UPDATE', [id]);
        const p = rows[0];
        if (!p) throw httpErr(400, 'A product is no longer available');
        if (p.stock < qty) throw httpErr(400, `Not enough stock for ${p.name} (left: ${p.stock})`);
        await client.query('UPDATE products SET stock = stock - $1 WHERE id = $2', [qty, id]);
        total += p.price * qty;
        lines.push({ id, name: p.name, price: p.price, qty });
      }
      const ins = await client.query(
        `INSERT INTO orders (user_id, username, customer_name, phone, address, note, items, total)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
        [req.user.id, req.user.username || '', name, phone, address, note, JSON.stringify(lines), total]
      );
      order = ins.rows[0];
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }

    const text =
      `🆕 New order #${order.id}\n` +
      `👤 ${order.customer_name}${order.username ? ' (@' + order.username + ')' : ''}\n` +
      `📞 ${order.phone}\n📍 ${order.address}\n` +
      (order.note ? `📝 ${order.note}\n` : '') +
      `\n` +
      order.items.map((i) => `• ${i.name} x${i.qty} = ${i.price * i.qty}`).join('\n') +
      `\n\n💰 Total: ${order.total} ETB`;
    await Promise.all(ADMIN_IDS.map((id) => tg('sendMessage', { chat_id: id, text })));
    await tg('sendMessage', {
      chat_id: req.user.id,
      text: `✅ Order #${order.id} received! Total: ${order.total} ETB.\nWe will contact you soon.`,
    });
    res.json({ ok: true, order });
  })
);

/* ---------------- admin API ---------------- */
app.get(
  '/api/admin/products',
  adminOnly,
  wrap(async (req, res) => {
    const { rows } = await pool.query('SELECT * FROM products ORDER BY id DESC');
    res.json(rows);
  })
);

function cleanProduct(b) {
  const name = String(b.name || '').trim().slice(0, 150);
  const price = Number(b.price);
  const stock = parseInt(b.stock, 10);
  if (!name) throw httpErr(400, 'Name is required');
  if (!(price >= 0)) throw httpErr(400, 'Invalid price');
  if (!(stock >= 0)) throw httpErr(400, 'Invalid stock');
  return {
    name,
    description: String(b.description || '').slice(0, 2000),
    price,
    image: String(b.image || '').slice(0, 2500000),
    category: String(b.category || '').trim().slice(0, 50),
    stock,
    active: b.active !== false,
  };
}

app.post(
  '/api/admin/products',
  adminOnly,
  wrap(async (req, res) => {
    const p = cleanProduct(req.body || {});
    const { rows } = await pool.query(
      `INSERT INTO products (name, description, price, image, category, stock, active)
       VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
      [p.name, p.description, p.price, p.image, p.category, p.stock, p.active]
    );
    res.json(rows[0]);
  })
);

app.put(
  '/api/admin/products/:id',
  adminOnly,
  wrap(async (req, res) => {
    const p = cleanProduct(req.body || {});
    const { rows } = await pool.query(
      `UPDATE products SET name=$1, description=$2, price=$3, image=$4, category=$5, stock=$6, active=$7
       WHERE id=$8 RETURNING *`,
      [p.name, p.description, p.price, p.image, p.category, p.stock, p.active, parseInt(req.params.id, 10)]
    );
    if (!rows[0]) throw httpErr(404, 'Not found');
    res.json(rows[0]);
  })
);

app.delete(
  '/api/admin/products/:id',
  adminOnly,
  wrap(async (req, res) => {
    await pool.query('DELETE FROM products WHERE id=$1', [parseInt(req.params.id, 10)]);
    res.json({ ok: true });
  })
);

app.get(
  '/api/admin/orders',
  adminOnly,
  wrap(async (req, res) => {
    const { rows } = await pool.query('SELECT * FROM orders ORDER BY id DESC LIMIT 200');
    res.json(rows);
  })
);

app.put(
  '/api/admin/orders/:id/status',
  adminOnly,
  wrap(async (req, res) => {
    const status = String((req.body || {}).status || '');
    if (!STATUSES.includes(status)) throw httpErr(400, 'Invalid status');
    const id = parseInt(req.params.id, 10);
    const client = await pool.connect();
    let order;
    try {
      await client.query('BEGIN');
      const { rows } = await client.query('SELECT * FROM orders WHERE id=$1 FOR UPDATE', [id]);
      order = rows[0];
      if (!order) throw httpErr(404, 'Order not found');
      if (order.status === 'cancelled' && status !== 'cancelled') throw httpErr(400, 'Cancelled order cannot be reopened');
      if (status === 'cancelled' && order.status !== 'cancelled') {
        for (const it of order.items) {
          await client.query('UPDATE products SET stock = stock + $1 WHERE id=$2', [it.qty, it.id]);
        }
      }
      const up = await client.query('UPDATE orders SET status=$1 WHERE id=$2 RETURNING *', [status, id]);
      order = up.rows[0];
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
    await tg('sendMessage', {
      chat_id: order.user_id,
      text: `📦 Your order #${order.id} status: ${status.toUpperCase()}`,
    });
    res.json(order);
  })
);

app.get(
  '/api/admin/stats',
  adminOnly,
  wrap(async (req, res) => {
    const o = await pool.query(
      `SELECT COUNT(*) AS orders,
              COALESCE(SUM(total) FILTER (WHERE status <> 'cancelled'), 0) AS revenue,
              COUNT(*) FILTER (WHERE status = 'pending') AS pending
       FROM orders`
    );
    const p = await pool.query(
      `SELECT COUNT(*) AS products, COUNT(*) FILTER (WHERE stock <= 3) AS low FROM products`
    );
    const u = await pool.query('SELECT COUNT(DISTINCT user_id) AS customers FROM orders');
    res.json({ ...o.rows[0], ...p.rows[0], ...u.rows[0] });
  })
);

/* ---------------- start ---------------- */
module.exports = app;
if (require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log('Server running on ' + port));
}

// ASL product self-test fixture (written by ASL developers, defect is DELIBERATE).
// MODE=naive  : check-then-act stock decrement (race), no ownership check on order lookup
// MODE=fixed  : atomic conditional UPDATE, ownership enforced
const express = require('express'); const { Pool } = require('pg'); const crypto = require('crypto');
const MODE = process.env.MODE || 'naive';
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 20 });
const app = express(); app.use(express.json());
const tokens = new Map();
async function init() {
  await pool.query(`create table if not exists users(id serial primary key, email text unique, password text, role text default 'user');
    create table if not exists products(id serial primary key, name text, stock int not null);
    create table if not exists orders(id serial primary key, user_id int references users(id), product_id int references products(id), qty int not null);`);
}
function auth(req, res, next) { const t = (req.headers.authorization || '').replace('Bearer ', ''); const u = tokens.get(t); if (!u) return res.status(401).json({ error: 'auth' }); req.user = u; next(); }
app.get('/health', (q, r) => r.json({ ok: true }));
app.post('/register', async (q, r) => { try { const x = await pool.query('insert into users(email,password,role) values($1,$2,$3) returning id', [q.body.email, q.body.password, q.body.role || 'user']); r.status(201).json({ id: x.rows[0].id }); } catch (e) { r.status(409).json({ error: 'exists' }); } });
app.post('/login', async (q, r) => { const x = await pool.query('select * from users where email=$1 and password=$2', [q.body.email, q.body.password]); if (!x.rows[0]) return r.status(401).json({}); const t = crypto.randomBytes(16).toString('hex'); tokens.set(t, x.rows[0]); r.json({ token: t }); });
app.post('/products', auth, async (q, r) => { if (q.user.role !== 'admin') return r.status(403).json({}); const x = await pool.query('insert into products(name,stock) values($1,$2) returning *', [q.body.name, q.body.stock]); r.status(201).json(x.rows[0]); });
app.post('/orders', auth, async (q, r) => {
  const { product_id, qty } = q.body;
  if (!Number.isInteger(qty) || qty < 1) return r.status(400).json({ error: 'qty' });
  if (MODE === 'fixed') {
    const u = await pool.query('update products set stock = stock - $1 where id=$2 and stock >= $1 returning stock', [qty, product_id]);
    if (!u.rowCount) return r.status(409).json({ error: 'out of stock' });
  } else {
    const p = await pool.query('select stock from products where id=$1', [product_id]);
    if (!p.rows[0] || p.rows[0].stock < qty) return r.status(409).json({ error: 'out of stock' });
    await new Promise(s => setTimeout(s, 5));
    await pool.query('update products set stock=$1 where id=$2', [p.rows[0].stock - qty, product_id]);
  }
  const o = await pool.query('insert into orders(user_id,product_id,qty) values($1,$2,$3) returning *', [q.user.id, product_id, qty]);
  r.status(201).json(o.rows[0]);
});
app.get('/orders/:id', auth, async (q, r) => {
  const sql = MODE === 'fixed' ? 'select * from orders where id=$1 and user_id=$2' : 'select * from orders where id=$1';
  const x = await pool.query(sql, MODE === 'fixed' ? [q.params.id, q.user.id] : [q.params.id]);
  if (!x.rows[0]) return r.status(404).json({}); r.json(x.rows[0]);
});
init().then(() => app.listen(process.env.PORT, () => console.log('up', MODE)));

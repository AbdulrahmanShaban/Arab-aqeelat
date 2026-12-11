'use strict';
// منصة عرب العقيلات - خادم الطلبات (بدون مكتبات خارجية، يحتاج Node 22.5+)
const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const PORT = +process.env.PORT || 3000, DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PASS = process.env.ADMIN_PASSWORD || '', TRUST = process.env.TRUST_PROXY === '1';
fs.mkdirSync(DIR, { recursive: true });
const db = new DatabaseSync(path.join(DIR, 'aqeelat.db'));
db.exec(`CREATE TABLE IF NOT EXISTS requests(ref TEXT PRIMARY KEY,service TEXT,name TEXT,phone TEXT,details TEXT,status TEXT DEFAULT 'جديد',note TEXT DEFAULT '',created INTEGER,updated INTEGER);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,ref TEXT,action TEXT,at INTEGER)`);
const SERVICES = ['المساعدات الاجتماعية','المساعدات الطبية','الدعم التعليمي','كفالة الأيتام','المساعدات المالية','التطوع','المبادرات المجتمعية','عضوية أو تطوع أو استفسار'];
const STATUS = ['جديد','قيد المراجعة','يحتاج استكمال بيانات','قيد الدراسة','مقبول','مرفوض','مكتمل'];
const hits = new Map();
const limited = ip => { const n = Date.now(), a = (hits.get(ip) || []).filter(t => n - t < 36e5); a.push(n); hits.set(ip, a); return a.length > 10 };
const send = (res, code, body, type = 'application/json; charset=utf-8') => {
  res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; connect-src 'self'; frame-ancestors 'none'" });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
};
const body = req => new Promise((ok, no) => { let s = ''; req.on('data', c => { s += c; if (s.length > 20000) { no(0); req.destroy() } }); req.on('end', () => { try { ok(JSON.parse(s)) } catch { no(0) } }) });
const h = s => crypto.createHash('sha256').update(s).digest();
const authed = req => { if (!PASS) return false; const m = /^Basic (.+)$/.exec(req.headers.authorization || ''); if (!m) return false; const [u, ...p] = Buffer.from(m[1], 'base64').toString().split(':'); return u === 'admin' && crypto.timingSafeEqual(h(p.join(':')), h(PASS)) };
const str = (v, n) => typeof v === 'string' ? v.trim().slice(0, n) : '';
const ADMIN = `<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>لوحة الإدارة</title>
<style>body{font:16px/1.7 'IBM Plex Sans Arabic',Tahoma,sans-serif;margin:0;background:#F5F0E5;color:#222820}header{background:#103D2B;color:#F5F0E5;padding:16px 24px;font-weight:700}main{padding:20px;max-width:1100px;margin:auto}
.r{background:#fff;border:1px solid #DCCAA5;border-radius:16px;padding:16px;margin:12px 0;display:grid;gap:8px}.r small{color:#5b5a4f}select,input,button{font:inherit;padding:8px 10px;border-radius:10px;border:1px solid #DCCAA5}button{background:#1B563B;color:#fff;border:0;cursor:pointer}.ref{font-family:Inter,sans-serif;direction:ltr;text-align:right;font-weight:700}</style>
<header>لوحة إدارة طلبات جمعية عرب العقيلات</header><main id="m">جارٍ التحميل...</main>
<script>const S=${JSON.stringify(STATUS)},m=document.getElementById('m');
const el=(t,x,c)=>{const e=document.createElement(t);if(x)e.textContent=x;if(c)e.className=c;return e};
async function load(){const r=await fetch('/api/admin/requests');if(!r.ok){m.textContent='تعذر التحميل';return}const a=await r.json();m.textContent='';if(!a.length)m.textContent='لا توجد طلبات بعد.';
for(const q of a){const d=el('div','', 'r');d.append(el('div',q.ref,'ref'),el('b',q.service+' - '+q.name),el('small','الهاتف: '+q.phone+' | '+new Date(q.created).toLocaleString('ar-EG')),el('div',q.details));
const s=el('select');S.forEach(x=>{const o=el('option',x);o.selected=x===q.status;s.append(o)});const n=el('input');n.placeholder='ملاحظة تظهر للمستخدم';n.value=q.note;const b=el('button','حفظ');
b.onclick=async()=>{b.disabled=true;await fetch('/api/admin/requests/'+q.ref,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({status:s.value,note:n.value})});b.disabled=false;b.textContent='تم الحفظ'};
d.append(s,n,b);m.append(d)}}load()</script></html>`;
http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'), p = u.pathname, ip = (TRUST && req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
  try {
    if (p === '/' && req.method === 'GET') return send(res, 200, fs.readFileSync(path.join(__dirname, 'index.html')), 'text/html; charset=utf-8');
    let m = /^\/assets\/([\w.-]+)$/.exec(p);
    if (m && req.method === 'GET' && fs.existsSync(path.join(__dirname, 'assets', m[1]))) return send(res, 200, fs.readFileSync(path.join(__dirname, 'assets', m[1])), 'image/jpeg');
    if (p === '/api/requests' && req.method === 'POST') {
      if (limited(ip)) return send(res, 429, { error: 'محاولات كثيرة، حاول لاحقًا' });
      const b = await body(req), q = { service: str(b.service, 80), name: str(b.name, 100), phone: str(b.phone, 30), details: str(b.details, 2000) };
      if (!SERVICES.includes(q.service) || !q.name || !q.phone || !q.details) return send(res, 400, { error: 'بيانات ناقصة' });
      const ref = 'AQ-' + new Date().getFullYear() + '-' + crypto.randomBytes(4).toString('hex').toUpperCase(), n = Date.now();
      db.prepare('INSERT INTO requests(ref,service,name,phone,details,created,updated) VALUES(?,?,?,?,?,?,?)').run(ref, q.service, q.name, q.phone, q.details, n, n);
      db.prepare('INSERT INTO audit(ref,action,at) VALUES(?,?,?)').run(ref, 'created', n);
      return send(res, 201, { ref });
    }
    m = /^\/api\/requests\/(AQ-\d{4}-[0-9A-F]{8})$/.exec(p);
    if (m && req.method === 'GET') {
      if (limited(ip + 't')) return send(res, 429, { error: 'محاولات كثيرة' });
      const r = db.prepare('SELECT service,status,note,created,updated FROM requests WHERE ref=?').get(m[1]);
      return r ? send(res, 200, r) : send(res, 404, { error: 'غير موجود' });
    }
    if (p === '/admin' || p.startsWith('/api/admin/')) {
      if (!PASS) return send(res, 503, 'ضع ADMIN_PASSWORD في إعدادات الخادم لتفعيل لوحة الإدارة', 'text/plain; charset=utf-8');
      if (!authed(req)) { res.setHeader('WWW-Authenticate', 'Basic realm="admin", charset="UTF-8"'); return send(res, 401, 'مطلوب تسجيل الدخول', 'text/plain; charset=utf-8'); }
      if (p === '/admin') return send(res, 200, ADMIN, 'text/html; charset=utf-8');
      if (p === '/api/admin/requests' && req.method === 'GET') return send(res, 200, db.prepare('SELECT * FROM requests ORDER BY created DESC LIMIT 500').all());
      m = /^\/api\/admin\/requests\/(AQ-\d{4}-[0-9A-F]{8})$/.exec(p);
      if (m && req.method === 'PATCH') {
        const b = await body(req), s = str(b.status, 40), note = str(b.note, 500);
        if (!STATUS.includes(s)) return send(res, 400, { error: 'حالة غير صحيحة' });
        const n = Date.now(); db.prepare('UPDATE requests SET status=?,note=?,updated=? WHERE ref=?').run(s, note, n, m[1]);
        db.prepare('INSERT INTO audit(ref,action,at) VALUES(?,?,?)').run(m[1], 'status:' + s, n);
        return send(res, 200, { ok: true });
      }
    }
    send(res, 404, { error: 'غير موجود' });
  } catch (e) { send(res, 400, { error: 'طلب غير صالح' }); }
}).listen(PORT, () => console.log('http://localhost:' + PORT + (PASS ? '' : '  (لوحة الإدارة معطلة: ضع ADMIN_PASSWORD)')));

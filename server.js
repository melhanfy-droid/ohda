'use strict';
/**
 * عهدة | Ohda — cloud backend
 * Node.js only, zero external dependencies:
 *   node:http + node:sqlite (built into Node 24) + crypto scrypt.
 * Run:  node server.js
 * Env:  PORT (default 3000), OHDA_DB (default ./ohda.db)
 */
const http = require('node:http');
const crypto = require('node:crypto');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const DB_PATH = process.env.OHDA_DB || path.join(__dirname, 'ohda.db');
const MAX_BODY_BYTES = 4 * 1024 * 1024; // attachment data URL (~2MB binary) + JSON overhead
const MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024; // decoded size
const SESSION_DAYS = 30;
const TRIAL_DAYS = 14;

// ---------------------------------------------------------------- database
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS companies (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    currency   TEXT NOT NULL DEFAULT 'SAR',
    tax_number TEXT NOT NULL DEFAULT '',
    commercial_registration TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id           INTEGER NOT NULL REFERENCES companies(id),
    role                 TEXT NOT NULL CHECK (role IN ('manager','employee')),
    name                 TEXT NOT NULL,
    email                TEXT NOT NULL UNIQUE,
    password_hash        TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    active               INTEGER NOT NULL DEFAULT 1,
    department           TEXT NOT NULL DEFAULT '',
    language             TEXT NOT NULL DEFAULT 'ar',
    currency             TEXT NOT NULL DEFAULT 'SAR',
    theme                TEXT NOT NULL DEFAULT 'light',
    created_at           TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_users_company ON users(company_id);

  CREATE TABLE IF NOT EXISTS sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

  CREATE TABLE IF NOT EXISTS movements (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id      INTEGER NOT NULL REFERENCES companies(id),
    employee_id     INTEGER NOT NULL REFERENCES users(id),
    type            TEXT NOT NULL CHECK (type IN ('custody','expense','return')),
    amount          REAL NOT NULL CHECK (amount > 0),
    description     TEXT NOT NULL DEFAULT '',
    project         TEXT NOT NULL DEFAULT '',
    supplier        TEXT NOT NULL DEFAULT '',
    payment_method  TEXT NOT NULL DEFAULT '',
    payment_source  TEXT NOT NULL DEFAULT 'custody'
                    CHECK (payment_source IN ('custody','personal','split')),
    custody_amount  REAL NOT NULL DEFAULT 0,
    personal_amount REAL NOT NULL DEFAULT 0,
    invoice_number  TEXT NOT NULL DEFAULT '',
    attachment_data TEXT,
    created_by      INTEGER NOT NULL REFERENCES users(id),
    created_at      TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_movements_company  ON movements(company_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_movements_employee ON movements(employee_id, created_at);

  CREATE TABLE IF NOT EXISTS subscriptions (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id         INTEGER NOT NULL UNIQUE REFERENCES companies(id),
    plan               TEXT NOT NULL DEFAULT 'trial',
    status             TEXT NOT NULL DEFAULT 'trialing',
    current_period_end TEXT NOT NULL,
    created_at         TEXT NOT NULL
  );
`);

// Migration for databases created before company-level currency existed:
// add companies.currency and backfill it from the manager's preference.
{
  const cols = db.prepare('PRAGMA table_info(companies)').all().map((c) => c.name);
  const justAdded = !cols.includes('currency');
  if (justAdded) {
    db.exec("ALTER TABLE companies ADD COLUMN currency TEXT NOT NULL DEFAULT 'SAR'");
  }
  for (const col of ['tax_number', 'commercial_registration']) {
    if (!cols.includes(col)) {
      db.exec(`ALTER TABLE companies ADD COLUMN ${col} TEXT NOT NULL DEFAULT ''`);
    }
  }
  if (justAdded) {
    // One-time backfill from the manager's previously chosen currency.
    db.exec(`
      UPDATE companies SET currency = COALESCE(
        (SELECT currency FROM users
          WHERE users.company_id = companies.id AND users.role = 'manager'
          ORDER BY users.id LIMIT 1), 'SAR')`);
  }
}

// Migration: payment source split (custody money vs employee's own money).
// Old movements are treated as paid fully from custody, so existing
// balances do not change: custody_amount = amount, personal_amount = 0.
{
  const cols = db.prepare('PRAGMA table_info(movements)').all().map((c) => c.name);
  if (!cols.includes('payment_source')) {
    db.exec("ALTER TABLE movements ADD COLUMN payment_source TEXT NOT NULL DEFAULT 'custody'");
  }
  if (!cols.includes('custody_amount')) {
    db.exec('ALTER TABLE movements ADD COLUMN custody_amount REAL NOT NULL DEFAULT 0');
  }
  if (!cols.includes('personal_amount')) {
    db.exec('ALTER TABLE movements ADD COLUMN personal_amount REAL NOT NULL DEFAULT 0');
  }
  // Backfill any row not yet split (fresh rows always set both amounts).
  db.exec(`UPDATE movements SET custody_amount = amount, personal_amount = 0
           WHERE custody_amount = 0 AND personal_amount = 0`);
}

// ---------------------------------------------------------------- helpers
const nowIso = () => new Date().toISOString();
const round2 = (n) => Math.round((Number(n) + Number.EPSILON) * 100) / 100;

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (msg) => new ApiError(400, msg);
const unauthorized = (msg = 'غير مصرح، سجّل الدخول أولاً') => new ApiError(401, msg);
const forbidden = (msg = 'ليست لديك صلاحية لهذا الإجراء') => new ApiError(403, msg);
const notFound = (msg = 'غير موجود') => new ApiError(404, msg);

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}
function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const expected = Buffer.from(parts[2], 'hex');
  const actual = crypto.scryptSync(password, parts[1], 64);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}
function generateTempPassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  let out = '';
  const bytes = crypto.randomBytes(10);
  for (const b of bytes) out += chars[b % chars.length];
  return out;
}
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + SESSION_DAYS * 86400e3).toISOString();
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?,?,?,?)')
    .run(sha256(token), userId, expires, nowIso());
  return token;
}

// validation
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function reqString(body, field, label, { max = 300 } = {}) {
  const v = body[field];
  if (typeof v !== 'string' || !v.trim()) throw bad(`حقل «${label}» مطلوب`);
  if (v.trim().length > max) throw bad(`حقل «${label}» طويل جداً`);
  return v.trim();
}
function optString(body, field, { max = 300, fallback = '' } = {}) {
  const v = body[field];
  if (v === undefined || v === null) return fallback;
  if (typeof v !== 'string') throw bad('قيمة نصية غير صحيحة');
  if (v.trim().length > max) throw bad('قيمة نصية طويلة جداً');
  return v.trim();
}
function validEmail(body) {
  const email = reqString(body, 'email', 'البريد الإلكتروني', { max: 200 }).toLowerCase();
  if (!EMAIL_RE.test(email)) throw bad('البريد الإلكتروني غير صحيح');
  return email;
}
function validPassword(value, label = 'كلمة المرور') {
  if (typeof value !== 'string' || value.length < 6) {
    throw bad(`${label} يجب أن تكون 6 أحرف على الأقل`);
  }
  if (value.length > 200) throw bad(`${label} طويلة جداً`);
  return value;
}
// Company identity numbers (recorded for documentation only — not verified
// against any government registry; no such verification service is connected).
// Flexible by design so non-Saudi companies are not rejected:
//  - Tax/VAT number: Saudi VAT numbers are 15 digits starting and ending
//    with 3; those are accepted as-is. Any other tax number of 10–20
//    letters/digits is also accepted (other countries' formats).
//  - Commercial registration: 7–15 digits (Saudi CRs are 10 digits).
// Arabic-Indic digits, spaces and dashes are normalised away.
function normaliseDigits(v) {
  return String(v)
    .replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)))
    .replace(/[۰-۹]/g, (d) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)))
    .replace(/[\s-]/g, '');
}
function validTaxNumber(value, { optional = false } = {}) {
  const v = normaliseDigits(typeof value === 'string' ? value.trim() : '');
  if (!v) {
    if (optional) return '';
    throw bad('الرقم الضريبي مطلوب');
  }
  if (!/^[A-Za-z0-9]{10,20}$/.test(v)) {
    throw bad('الرقم الضريبي غير صحيح — السعودي 15 رقماً يبدأ وينتهي بـ3');
  }
  return v.toUpperCase();
}
function validCommercialRegistration(value, { optional = false } = {}) {
  const v = normaliseDigits(typeof value === 'string' ? value.trim() : '');
  if (!v) {
    if (optional) return '';
    throw bad('رقم السجل التجاري مطلوب');
  }
  if (!/^\d{7,15}$/.test(v)) {
    throw bad('رقم السجل التجاري يجب أن يكون أرقاماً (7 إلى 15 رقماً)');
  }
  return v;
}
function validAmount(value) {
  const n = typeof value === 'string' ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isFinite(n) || n <= 0) {
    throw bad('المبلغ يجب أن يكون رقماً أكبر من صفر');
  }
  const rounded = round2(n);
  if (rounded <= 0) throw bad('المبلغ يجب أن يكون رقماً أكبر من صفر');
  if (rounded > 1e12) throw bad('المبلغ كبير جداً');
  return rounded;
}
function validAttachment(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !value.startsWith('data:') || !value.includes(';base64,')) {
    throw bad('المرفق يجب أن يكون بصيغة data URL (base64)');
  }
  const b64 = value.slice(value.indexOf(';base64,') + 8);
  const approxBytes = Math.floor((b64.length * 3) / 4);
  if (approxBytes > MAX_ATTACHMENT_BYTES) throw bad('حجم المرفق يتجاوز 2 ميجابايت');
  return value;
}

// serializers
// Currency belongs to the company and is set by the financial manager only;
// every user of the company sees that same currency.
function companyCurrency(companyId) {
  const row = db.prepare('SELECT currency FROM companies WHERE id = ?').get(companyId);
  return (row && row.currency) || 'SAR';
}
function publicUser(u) {
  return {
    id: u.id, companyId: u.company_id, role: u.role, name: u.name, email: u.email,
    department: u.department, language: u.language,
    currency: companyCurrency(u.company_id), theme: u.theme,
    mustChangePassword: !!u.must_change_password, active: !!u.active, createdAt: u.created_at,
  };
}
function publicCompany(c, { manager = false } = {}) {
  if (!c) return null;
  const sub = db.prepare('SELECT * FROM subscriptions WHERE company_id = ?').get(c.id);
  return {
    id: c.id, name: c.name, currency: c.currency || 'SAR', createdAt: c.created_at,
    // Tax number / commercial registration are manager-only documentation
    // data; employees never receive them.
    ...(manager ? {
      taxNumber: c.tax_number || '',
      commercialRegistration: c.commercial_registration || '',
    } : {}),
    subscription: sub ? {
      plan: sub.plan, status: sub.status, currentPeriodEnd: sub.current_period_end,
    } : null,
  };
}
function publicMovement(m) {
  return {
    id: m.id, companyId: m.company_id, employeeId: m.employee_id,
    employeeName: m.employee_name !== undefined ? m.employee_name : undefined,
    type: m.type, amount: round2(m.amount), description: m.description,
    project: m.project, supplier: m.supplier, paymentMethod: m.payment_method,
    paymentSource: m.payment_source || 'custody',
    custodyAmount: round2(m.custody_amount != null ? m.custody_amount : m.amount),
    personalAmount: round2(m.personal_amount || 0),
    invoiceNumber: m.invoice_number, hasAttachment: !!m.attachment_data,
    // Running custody balance right after this movement (full amount counts,
    // may be negative); present on list queries, absent on single inserts.
    ...(m.balance_after !== undefined && m.balance_after !== null
      ? { balanceAfter: round2(m.balance_after) } : {}),
    createdBy: m.created_by, createdAt: m.created_at,
  };
}

// Balance is derived ONLY from movement type + total amount, exactly as
// before: custody received is positive, the FULL expense amount and returns
// are negative — the balance may go negative (custody 200, expense 400 =>
// -200). The payment-source split (custody part / personal part) is
// DOCUMENTATION on the movement/invoice only, so it can be seen later who
// paid what; it does NOT change the balance calculation.
function totalsFor(where, params) {
  const row = db.prepare(`
    SELECT
      COALESCE(SUM(CASE WHEN type='custody' THEN amount ELSE 0 END),0) AS custody,
      COALESCE(SUM(CASE WHEN type='expense' THEN amount ELSE 0 END),0) AS expenses,
      COALESCE(SUM(CASE WHEN type='expense' THEN custody_amount ELSE 0 END),0) AS custody_expenses,
      COALESCE(SUM(CASE WHEN type='expense' THEN personal_amount ELSE 0 END),0) AS personal_expenses,
      COALESCE(SUM(CASE WHEN type='return'  THEN amount ELSE 0 END),0) AS returns
    FROM movements WHERE ${where}`).get(...params);
  const custody = round2(row.custody), expenses = round2(row.expenses), returns = round2(row.returns);
  const custodyExpenses = round2(row.custody_expenses);
  const personalExpenses = round2(row.personal_expenses);
  return {
    custody, expenses, custodyExpenses, personalExpenses,
    personalDue: personalExpenses, returns,
    balance: round2(custody - expenses - returns),
  };
}
const employeeTotals = (employeeId) => totalsFor('employee_id = ?', [employeeId]);
const employeeBalance = (employeeId) => employeeTotals(employeeId).balance;

function insertMovement({ companyId, employeeId, type, amount, description = '', project = '',
  supplier = '', paymentMethod = '', paymentSource = 'custody',
  custodyAmount = null, personalAmount = null,
  invoiceNumber = '', attachmentData = null, createdBy }) {
  if (custodyAmount === null) custodyAmount = amount;
  if (personalAmount === null) personalAmount = 0;
  const info = db.prepare(`
    INSERT INTO movements (company_id, employee_id, type, amount, description, project,
      supplier, payment_method, payment_source, custody_amount, personal_amount,
      invoice_number, attachment_data, created_by, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(companyId, employeeId, type, amount, description, project, supplier,
      paymentMethod, paymentSource, custodyAmount, personalAmount,
      invoiceNumber, attachmentData, createdBy, nowIso());
  return db.prepare('SELECT * FROM movements WHERE id = ?').get(Number(info.lastInsertRowid));
}
function movementsQuery(where, params, limit = 1000) {
  // balance_after is computed over the employee's FULL history in the inner
  // query (window before the outer filter), so filtered lists — latest
  // expenses, a report period — still show the true running balance.
  return db.prepare(`
    SELECT * FROM (
      SELECT m.*, u.name AS employee_name,
        SUM(CASE WHEN m.type = 'custody' THEN m.amount ELSE -m.amount END)
          OVER (PARTITION BY m.employee_id
                ORDER BY m.created_at ASC, m.id ASC
                ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS balance_after
      FROM movements m JOIN users u ON u.id = m.employee_id
    ) m
    WHERE ${where} ORDER BY m.created_at DESC, m.id DESC LIMIT ?`)
    .all(...params, limit).map(publicMovement);
}
function getCompanyEmployee(companyId, employeeId) {
  const emp = db.prepare(
    "SELECT * FROM users WHERE id = ? AND company_id = ? AND role = 'employee'")
    .get(employeeId, companyId);
  if (!emp) throw notFound('الموظف غير موجود في شركتك');
  return emp;
}
function employeeSummary(emp) {
  const t = employeeTotals(emp.id);
  const last = db.prepare(
    'SELECT MAX(created_at) AS at FROM movements WHERE employee_id = ?').get(emp.id);
  return {
    id: emp.id, name: emp.name, email: emp.email, department: emp.department,
    active: !!emp.active, mustChangePassword: !!emp.must_change_password,
    balance: t.balance, custodyTotal: t.custody, expenseTotal: t.expenses,
    custodyExpenseTotal: t.custodyExpenses, personalExpenseTotal: t.personalExpenses,
    personalDue: t.personalDue,
    returnTotal: t.returns, lastMovementAt: last.at || null,
  };
}

// ---------------------------------------------------------------- http core
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Access-Control-Allow-Origin': '*',
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new ApiError(413, 'حجم الطلب كبير جداً'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(bad('جسم الطلب يجب أن يكون JSON object'));
        }
        resolve(parsed);
      } catch { reject(bad('جسم الطلب ليس JSON صحيحاً')); }
    });
    req.on('error', reject);
  });
}
function authenticate(req) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) throw unauthorized();
  const session = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(sha256(match[1].trim()));
  if (!session) throw unauthorized('الجلسة غير صالحة، سجّل الدخول من جديد');
  if (new Date(session.expires_at).getTime() <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(session.id);
    throw unauthorized('انتهت الجلسة، سجّل الدخول من جديد');
  }
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(session.user_id);
  if (!user) throw unauthorized();
  if (!user.active) throw forbidden('الحساب معطّل، تواصل مع المدير المالي');
  return { user, session };
}
function requireManager(user) {
  if (user.role !== 'manager') throw forbidden('هذه العملية للمدير المالي فقط');
}
function requireEmployee(user) {
  if (user.role !== 'employee') throw forbidden('هذه العملية للموظفين فقط');
}

// Expense payment source (documentation only, balance uses total amount):
// 'custody' (all from custody money), 'personal'
// (all from the employee's own money), or 'split'
// (part custody, part personal; the two parts must add up to the amount).
// Missing fields default to fully-from-custody for older clients.
function validPaymentSplit(body, amount) {
  let source = body.paymentSource ?? body.payment_source;
  if (source === undefined || source === null || source === '') {
    if ((body.custodyAmount ?? body.custody_amount) === undefined && (body.personalAmount ?? body.personal_amount) === undefined) {
      return { paymentSource: 'custody', custodyAmount: amount, personalAmount: 0 };
    }
const cp0 = Number(body.custodyAmount ?? body.custody_amount);
    const pp0 = Number(body.personalAmount ?? body.personal_amount);
    source = pp0 > 0 && !(cp0 > 0) ? 'personal' : cp0 > 0 && !(pp0 > 0) ? 'custody' : 'split';
  }
  if (!['custody', 'personal', 'split'].includes(source)) {
    throw bad('مصدر الدفع يجب أن يكون من العهدة أو شخصي أو الاثنين');
  }
  if (source === 'custody') return { paymentSource: source, custodyAmount: amount, personalAmount: 0 };
  if (source === 'personal') return { paymentSource: source, custodyAmount: 0, personalAmount: amount };
  const part = (v, label) => {
    const n = typeof v === 'string' ? Number(v) : v;
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
      throw bad(`${label} يجب أن يكون رقماً لا يقل عن صفر`);
    }
    return round2(n);
  };
  const custodyAmount = part(body.custodyAmount ?? body.custody_amount, 'المدفوع من العهدة');
  const personalAmount = part(body.personalAmount ?? body.personal_amount, 'المدفوع شخصياً');
  if (custodyAmount <= 0 || personalAmount <= 0) {
    throw bad('عند اختيار «الاثنان» يجب أن يكون كل جزء أكبر من صفر');
  }
  if (Math.abs(round2(custodyAmount + personalAmount) - amount) > 0.005) {
    throw bad('مجموع المدفوع من العهدة والمدفوع شخصياً يجب أن يساوي مبلغ المصروف');
  }
  return { paymentSource: source, custodyAmount, personalAmount };
}

// ---------------------------------------------------------------- handlers
const routes = [];
function route(method, pattern, handler, { auth = true } = {}) {
  const keys = [];
  const regex = new RegExp('^' + pattern.replace(/:[^/]+/g, (m) => {
    keys.push(m.slice(1)); return '([^/]+)';
  }) + '$');
  routes.push({ method, regex, keys, handler, auth });
}

route('GET', '/api/health', () => ({ ok: true, app: 'Ohda' }), { auth: false });
route('GET', '/', () => ({ ok: true, app: 'Ohda' }), { auth: false });

route('POST', '/api/auth/setup-manager', ({ body }) => {
  const companyName = reqString(body, 'companyName', 'اسم الشركة');
  const name = reqString(body, 'name', 'الاسم');
  const email = validEmail(body);
  const password = validPassword(body.password);
  // Optional at registration: a company may document them now or complete
  // them later from manager settings; format is checked when entered.
  const taxNumber = validTaxNumber(body.taxNumber, { optional: true });
  const commercialRegistration = validCommercialRegistration(body.commercialRegistration, { optional: true });
  const currency = optString(body, 'currency', { max: 10, fallback: 'SAR' }) || 'SAR';
  const language = optString(body, 'language', { max: 10, fallback: 'ar' }) || 'ar';
  if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
    throw new ApiError(409, 'هذا البريد مسجّل من قبل، سجّل الدخول');
  }
  let user;
  db.exec('BEGIN');
  try {
    const company = db.prepare(
      'INSERT INTO companies (name, currency, tax_number, commercial_registration, created_at) VALUES (?,?,?,?,?)')
      .run(companyName, currency, taxNumber, commercialRegistration, nowIso());
    const companyId = Number(company.lastInsertRowid);
    const info = db.prepare(`
      INSERT INTO users (company_id, role, name, email, password_hash, department,
        language, currency, created_at)
      VALUES (?, 'manager', ?, ?, ?, '', ?, ?, ?)`)
      .run(companyId, name, email, hashPassword(password), language, currency, nowIso());
    const periodEnd = new Date(Date.now() + TRIAL_DAYS * 86400e3).toISOString();
    db.prepare(`
      INSERT INTO subscriptions (company_id, plan, status, current_period_end, created_at)
      VALUES (?, 'trial', 'trialing', ?, ?)`).run(companyId, periodEnd, nowIso());
    user = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(info.lastInsertRowid));
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  return {
    status: 201,
    data: { token: createSession(user.id), user: publicUser(user), company: publicCompany(company, { manager: true }) },
  };
}, { auth: false });

route('POST', '/api/auth/login', ({ body }) => {
  const email = validEmail(body);
  if (typeof body.password !== 'string' || !body.password) throw bad('كلمة المرور مطلوبة');
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !verifyPassword(body.password, user.password_hash)) {
    throw unauthorized('البريد أو كلمة المرور غير صحيحة');
  }
  if (!user.active) throw forbidden('الحساب معطّل، تواصل مع المدير المالي');
  return { token: createSession(user.id), user: publicUser(user) };
}, { auth: false });

route('POST', '/api/auth/change-password', ({ body, user }) => {
  if (typeof body.currentPassword !== 'string' ||
      !verifyPassword(body.currentPassword, user.password_hash)) {
    throw unauthorized('كلمة المرور الحالية غير صحيحة');
  }
  const newPassword = validPassword(body.newPassword, 'كلمة المرور الجديدة');
  db.prepare('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?')
    .run(hashPassword(newPassword), user.id);
  const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  return { ok: true, user: publicUser(fresh) };
});

route('POST', '/api/auth/logout', ({ session }) => {
  db.prepare('DELETE FROM sessions WHERE id = ?').run(session.id);
  return { ok: true };
});

route('GET', '/api/me', ({ user }) => {
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  return { user: publicUser(user), company: publicCompany(company, { manager: user.role === 'manager' }) };
});

route('PATCH', '/api/me/preferences', ({ body, user }) => {
  const language = body.language !== undefined
    ? optString(body, 'language', { max: 10 }) : user.language;
  // Currency is company-wide and set by the financial manager only.
  // An employee sending a currency value has it ignored, never applied.
  let currency = companyCurrency(user.company_id);
  if (body.currency !== undefined && user.role === 'manager') {
    currency = optString(body, 'currency', { max: 10 });
    if (!/^[A-Z]{3}$/.test(currency)) throw bad('رمز العملة غير صحيح');
    db.prepare('UPDATE companies SET currency = ? WHERE id = ?').run(currency, user.company_id);
  }
  let theme = user.theme;
  if (body.theme !== undefined) {
    theme = optString(body, 'theme', { max: 10 });
    if (!['light', 'dark', 'auto'].includes(theme)) throw bad('المظهر يجب أن يكون light أو dark أو auto');
  }
  if (!language) throw bad('اللغة لا يمكن أن تكون فارغة');
  db.prepare('UPDATE users SET language = ?, currency = ?, theme = ? WHERE id = ?')
    .run(language, currency, theme, user.id);
  return { user: publicUser(db.prepare('SELECT * FROM users WHERE id = ?').get(user.id)) };
});

// ---- manager
route('GET', '/api/manager/dashboard', ({ user }) => {
  requireManager(user);
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  const employees = db.prepare(
    "SELECT * FROM users WHERE company_id = ? AND role = 'employee' ORDER BY name")
    .all(user.company_id);
  const t = totalsFor('company_id = ?', [user.company_id]);
  return {
    company: publicCompany(company, { manager: true }),
    totals: { ...t, employees: employees.length },
    employees: employees.map(employeeSummary),
    latestExpenses: movementsQuery("m.company_id = ? AND m.type = 'expense'",
      [user.company_id], 50),
  };
});

route('PATCH', '/api/manager/company', ({ body, user }) => {
  requireManager(user);
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  let { name, currency } = company;
  let taxNumber = company.tax_number || '';
  let commercialRegistration = company.commercial_registration || '';
  if (body.name !== undefined) name = reqString(body, 'name', 'اسم الشركة');
  if (body.currency !== undefined) {
    currency = optString(body, 'currency', { max: 10 }).toUpperCase();
    if (!/^[A-Z]{3}$/.test(currency)) throw bad('رمز العملة غير صحيح');
  }
  if (body.taxNumber !== undefined) taxNumber = validTaxNumber(body.taxNumber, { optional: true });
  if (body.commercialRegistration !== undefined) {
    commercialRegistration = validCommercialRegistration(body.commercialRegistration, { optional: true });
  }
  db.prepare(
    'UPDATE companies SET name = ?, currency = ?, tax_number = ?, commercial_registration = ? WHERE id = ?')
    .run(name, currency, taxNumber, commercialRegistration, user.company_id);
  const fresh = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  return { company: publicCompany(fresh, { manager: true }) };
});

route('POST', '/api/manager/employees', ({ body, user }) => {
  requireManager(user);
  const name = reqString(body, 'name', 'اسم الموظف');
  const email = validEmail(body);
  const department = optString(body, 'department');
  const tempPassword = body.tempPassword !== undefined && body.tempPassword !== ''
    ? validPassword(body.tempPassword, 'كلمة المرور المؤقتة')
    : generateTempPassword();
  let firstCustody = null;
  if (body.firstCustodyAmount !== undefined && body.firstCustodyAmount !== null &&
      body.firstCustodyAmount !== '') {
    firstCustody = validAmount(body.firstCustodyAmount);
  }
  const firstDesc = optString(body, 'firstCustodyDescription', { fallback: 'عهدة أولى' }) || 'عهدة أولى';
  if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
    throw new ApiError(409, 'هذا البريد مسجّل من قبل');
  }
  let employee;
  db.exec('BEGIN');
  try {
    const info = db.prepare(`
      INSERT INTO users (company_id, role, name, email, password_hash, must_change_password,
        department, language, currency, theme, created_at)
      VALUES (?, 'employee', ?, ?, ?, 1, ?, ?, ?, ?, ?)`)
      .run(user.company_id, name, email, hashPassword(tempPassword), department,
        user.language, companyCurrency(user.company_id), user.theme, nowIso());
    employee = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(info.lastInsertRowid));
    if (firstCustody !== null) {
      insertMovement({
        companyId: user.company_id, employeeId: employee.id, type: 'custody',
        amount: firstCustody, description: firstDesc, createdBy: user.id,
      });
    }
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return {
    status: 201,
    data: { employee: { ...publicUser(employee), balance: employeeBalance(employee.id) }, tempPassword },
  };
});

route('POST', '/api/manager/custody', ({ body, user }) => {
  requireManager(user);
  const employeeId = Number(body.employeeId);
  if (!Number.isInteger(employeeId)) throw bad('معرّف الموظف مطلوب');
  const employee = getCompanyEmployee(user.company_id, employeeId);
  const amount = validAmount(body.amount);
  const description = optString(body, 'description', { fallback: 'عهدة' }) || 'عهدة';
  const movement = insertMovement({
    companyId: user.company_id, employeeId: employee.id, type: 'custody',
    amount, description, createdBy: user.id,
  });
  return {
    status: 201,
    data: { movement: publicMovement(movement), balance: employeeBalance(employee.id) },
  };
});

route('GET', '/api/manager/employees/:id', ({ params, user }) => {
  requireManager(user);
  const employee = getCompanyEmployee(user.company_id, Number(params.id));
  return {
    employee: { ...publicUser(employee), ...employeeSummary(employee) },
    movements: movementsQuery('m.employee_id = ?', [employee.id]),
  };
});

route('POST', '/api/manager/employees/:id/reset-password', ({ params, user }) => {
  requireManager(user);
  const employee = getCompanyEmployee(user.company_id, Number(params.id));
  const tempPassword = generateTempPassword();
  db.prepare('UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?')
    .run(hashPassword(tempPassword), employee.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(employee.id);
  return { tempPassword };
});

route('PATCH', '/api/manager/employees/:id', ({ body, params, user }) => {
  requireManager(user);
  const employee = getCompanyEmployee(user.company_id, Number(params.id));
  const name = body.name !== undefined ? reqString(body, 'name', 'اسم الموظف') : employee.name;
  const department = body.department !== undefined
    ? optString(body, 'department') : employee.department;
  let active = employee.active;
  if (body.active !== undefined) {
    if (typeof body.active !== 'boolean') throw bad('قيمة التفعيل يجب أن تكون true أو false');
    active = body.active ? 1 : 0;
  }
  db.prepare('UPDATE users SET name = ?, department = ?, active = ? WHERE id = ?')
    .run(name, department, active, employee.id);
  if (!active) db.prepare('DELETE FROM sessions WHERE user_id = ?').run(employee.id);
  const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(employee.id);
  return { employee: { ...publicUser(fresh), balance: employeeBalance(fresh.id) } };
});

// ---- employee
route('GET', '/api/employee/me', ({ user }) => {
  requireEmployee(user);
  const totals = employeeTotals(user.id);
  const projects = db.prepare(`
    SELECT DISTINCT project FROM movements
    WHERE employee_id = ? AND project <> '' ORDER BY project`).all(user.id)
    .map((r) => r.project);
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  return {
    user: publicUser(user), company: publicCompany(company),
    balance: totals.balance, totals,
    movements: movementsQuery('m.employee_id = ?', [user.id]),
    projects,
  };
});

route('POST', '/api/employee/movements', ({ body, user }) => {
  requireEmployee(user);
  if (body.type === 'custody') {
    throw forbidden('الموظف لا يستطيع إضافة عهدة، العهدة يضيفها المدير المالي فقط');
  }
  if (body.type !== 'expense' && body.type !== 'return') {
    throw bad('نوع الحركة يجب أن يكون expense أو return');
  }
  const amount = validAmount(body.amount);
  const split = body.type === 'expense'
    ? validPaymentSplit(body, amount)
    : { paymentSource: 'custody', custodyAmount: amount, personalAmount: 0 };
  const movement = insertMovement({
    companyId: user.company_id, employeeId: user.id, type: body.type,
    amount, ...split,
    description: optString(body, 'description'),
    project: optString(body, 'project'),
    supplier: optString(body, 'supplier'),
    paymentMethod: optString(body, 'paymentMethod', { max: 100 }),
    invoiceNumber: optString(body, 'invoiceNumber', { max: 100 }),
    attachmentData: validAttachment(body.attachmentDataUrl),
    createdBy: user.id,
  });
  return {
    status: 201,
    data: {
      movement: publicMovement(movement), balance: employeeBalance(user.id),
      totals: employeeTotals(user.id),
    },
  };
});

// ---- shared movements / report
function getVisibleMovement(user, id) {
  const m = db.prepare('SELECT * FROM movements WHERE id = ? AND company_id = ?')
    .get(Number(id), user.company_id);
  if (!m) throw notFound('الحركة غير موجودة');
  if (user.role === 'employee' && m.employee_id !== user.id) throw notFound('الحركة غير موجودة');
  return m;
}

route('DELETE', '/api/movements/:id', ({ params, user }) => {
  const m = getVisibleMovement(user, params.id);
  if (user.role === 'employee' && m.type === 'custody') {
    throw forbidden('الموظف لا يستطيع حذف حركات العهدة');
  }
  db.prepare('DELETE FROM movements WHERE id = ?').run(m.id);
  return { ok: true, balance: employeeBalance(m.employee_id) };
});

route('GET', '/api/movements/:id/attachment', ({ params, user }) => {
  const m = getVisibleMovement(user, params.id);
  if (!m.attachment_data) throw notFound('لا يوجد مرفق لهذه الحركة');
  return { dataUrl: m.attachment_data };
});

route('GET', '/api/report', ({ query, user }) => {
  const clauses = ['m.company_id = ?'];
  const params = [user.company_id];
  const totalClauses = ['company_id = ?'];
  const totalParams = [user.company_id];

  if (user.role === 'employee') {
    clauses.push('m.employee_id = ?'); params.push(user.id);
    totalClauses.push('employee_id = ?'); totalParams.push(user.id);
  } else if (query.get('employeeId')) {
    const employee = getCompanyEmployee(user.company_id, Number(query.get('employeeId')));
    clauses.push('m.employee_id = ?'); params.push(employee.id);
    totalClauses.push('employee_id = ?'); totalParams.push(employee.id);
  }
  const from = query.get('from');
  const to = query.get('to');
  if (from) {
    const fromIso = /^\d{4}-\d{2}-\d{2}$/.test(from) ? `${from}T00:00:00.000Z` : from;
    if (Number.isNaN(Date.parse(fromIso))) throw bad('تاريخ البداية غير صحيح');
    clauses.push('m.created_at >= ?'); params.push(new Date(fromIso).toISOString());
    totalClauses.push('created_at >= ?'); totalParams.push(new Date(fromIso).toISOString());
  }
  if (to) {
    let toExclusive;
    if (/^\d{4}-\d{2}-\d{2}$/.test(to)) {
      toExclusive = new Date(`${to}T00:00:00.000Z`);
      toExclusive.setUTCDate(toExclusive.getUTCDate() + 1);
    } else {
      toExclusive = new Date(to);
      if (Number.isNaN(toExclusive.getTime())) throw bad('تاريخ النهاية غير صحيح');
      toExclusive = new Date(toExclusive.getTime() + 1);
    }
    if (Number.isNaN(toExclusive.getTime())) throw bad('تاريخ النهاية غير صحيح');
    clauses.push('m.created_at < ?'); params.push(toExclusive.toISOString());
    totalClauses.push('created_at < ?'); totalParams.push(toExclusive.toISOString());
  }
  // An employee's report is always scoped to their own movements only.
  const subjectId = user.role === 'employee' ? user.id
    : (query.get('employeeId') ? Number(query.get('employeeId')) : null);
  const overall = subjectId ? employeeTotals(subjectId) : null;
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  return {
    scope: user.role === 'employee' ? 'own' : (subjectId ? 'employee' : 'company'),
    currency: companyCurrency(user.company_id),
    company: publicCompany(company, { manager: user.role === 'manager' }),
    employee: subjectId ? (() => {
      const e = db.prepare('SELECT * FROM users WHERE id = ?').get(subjectId);
      return e ? { id: e.id, name: e.name, email: e.email, department: e.department } : null;
    })() : null,
    movements: movementsQuery(clauses.join(' AND '), params, 5000),
    totals: totalsFor(totalClauses.join(' AND '), totalParams),
    // Remaining custody balance overall (not just the report period).
    balance: overall ? overall.balance : totalsFor('company_id = ?', [user.company_id]).balance,
    overallTotals: overall,
  };
});

// ---------------------------------------------------------------- server
const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  try {
    const url = new URL(req.url, 'http://localhost');
    const pathname = url.pathname.replace(/\/+$/, '') || '/';
    const matched = routes.find((r) => r.method === req.method && r.regex.test(pathname));
    if (!matched) throw notFound('المسار غير موجود');
    const params = {};
    matched.keys.forEach((key, i) => {
      params[key] = decodeURIComponent(matched.regex.exec(pathname)[i + 1]);
    });
    const body = ['POST', 'PATCH', 'PUT'].includes(req.method) ? await readBody(req) : {};
    const ctx = { body, params, query: url.searchParams, user: null, session: null };
    if (matched.auth) Object.assign(ctx, authenticate(req));
    const result = await matched.handler(ctx);
    if (result && typeof result === 'object' && 'status' in result && 'data' in result) {
      return sendJson(res, result.status, result.data);
    }
    return sendJson(res, 200, result ?? { ok: true });
  } catch (err) {
    if (err instanceof ApiError) return sendJson(res, err.status, { error: err.message });
    console.error(err);
    return sendJson(res, 500, { error: 'حدث خطأ في الخادم، حاول مرة أخرى' });
  }
});

server.listen(PORT, () => {
  console.log(`Ohda backend listening on port ${server.address().port} (db: ${DB_PATH})`);
});

'use strict';
/**
 * عهدة | Ohda — cloud backend
 * Node.js only, zero external dependencies:
 *   node:http + node:sqlite (built into Node 24) + crypto scrypt.
 * Run:  node server.js
 * Env:  PORT (default 3000), OHDA_DB (default ./ohda.db),
 *       OHDA_OWNER_EMAIL (program owner: a manager whose email matches it
 *       gets the /api/owner/* endpoints; unset = no owner endpoints)
 */
const http = require('node:http');
const crypto = require('node:crypto');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const DB_PATH = process.env.OHDA_DB || path.join(__dirname, 'ohda.db');
const MAX_BODY_BYTES = 4 * 1024 * 1024; // attachment data URL (~2MB binary) + JSON overhead
const MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024; // decoded size
const SESSION_DAYS = 30; // sliding: active sessions are renewed (see authenticate)
const TRIAL_DAYS = 14;
const SERVER_VERSION = '2026-12-18.6';
const MAX_AVATAR_BYTES = 512 * 1024; // decoded profile photo size
// Program owner: only a manager account whose email exactly matches this
// environment variable (case-insensitive) may use /api/owner/*. The value
// itself is never returned by any endpoint.
const OWNER_EMAIL = String(process.env.OHDA_OWNER_EMAIL || '').trim().toLowerCase();
// Subscription plans and their active-employee limits (null = unlimited).
// The owner may override a company's limit per company (employee_limit).
// There is no payment gateway: the owner activates/changes plans manually
// after payment happens outside the system.
const PLAN_EMPLOYEE_LIMITS = { trial: 5, basic: 10, pro: 30, enterprise: null };
const PLAN_LABELS = {
  trial: 'تجريبية', basic: 'أساسية', pro: 'احترافية', enterprise: 'مؤسسات',
};
const SUBSCRIPTION_STATUSES = ['trialing', 'active', 'past_due', 'suspended', 'cancelled'];
// After a trial/paid period ends the company keeps FULL access for this
// grace period (with visible alerts), then drops to read-only — data is
// never deleted and reading/exporting keeps working. No silent cut-off.
const SUBSCRIPTION_GRACE_DAYS = 7;
const MISSING_ATTACHMENT_DAYS = 7; // expense without document older than this alerts
const STALE_CUSTODY_DAYS = 30; // unsettled custody period at least this old alerts
const DUPLICATE_WINDOW_DAYS = 7; // same amount+supplier within this window warns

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
    low_balance_threshold REAL,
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
    avatar_data          TEXT,
    low_balance_threshold REAL,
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
    approval_status TEXT NOT NULL DEFAULT 'approved'
                    CHECK (approval_status IN ('pending','approved','rejected')),
    approval_decided_by INTEGER REFERENCES users(id),
    approval_decided_at TEXT,
    approval_note   TEXT NOT NULL DEFAULT '',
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
    employee_limit     INTEGER,
    current_period_end TEXT NOT NULL,
    created_at         TEXT NOT NULL
  );

  -- Employee custody requests: an employee asks for custody; the manager
  -- approves (awareness/transfer intent ONLY — no movement is created and
  -- the balance does not change; the manager adds the custody manually
  -- with the actual transferred amount, which may differ from the request)
  -- or rejects (likewise no movement, no balance change). A request itself
  -- never moves money. created_movement_id is legacy (pre-2026-12-18.6
  -- approvals created a movement) and stays null for new decisions.
  CREATE TABLE IF NOT EXISTS custody_requests (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id          INTEGER NOT NULL REFERENCES companies(id),
    employee_id         INTEGER NOT NULL REFERENCES users(id),
    amount              REAL NOT NULL CHECK (amount > 0),
    description         TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','approved','rejected')),
    decision_note       TEXT NOT NULL DEFAULT '',
    decided_by          INTEGER REFERENCES users(id),
    decided_at          TEXT,
    created_movement_id INTEGER REFERENCES movements(id) ON DELETE SET NULL,
    created_at          TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_custody_requests_company
    ON custody_requests(company_id, status, created_at);
  CREATE INDEX IF NOT EXISTS idx_custody_requests_employee
    ON custody_requests(employee_id, created_at);

  -- In-app notifications (no SMS / push service is connected).
  CREATE TABLE IF NOT EXISTS notifications (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id        INTEGER NOT NULL REFERENCES companies(id),
    recipient_user_id INTEGER NOT NULL REFERENCES users(id),
    type              TEXT NOT NULL,
    title             TEXT NOT NULL,
    body              TEXT NOT NULL DEFAULT '',
    movement_id       INTEGER REFERENCES movements(id) ON DELETE SET NULL,
    custody_request_id INTEGER REFERENCES custody_requests(id) ON DELETE SET NULL,
    employee_id       INTEGER REFERENCES users(id),
    read_at           TEXT,
    created_at        TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_notifications_recipient
    ON notifications(recipient_user_id, read_at, created_at);

  -- Custody settlement / period closing: a snapshot report of the period
  -- since the previous settlement. Closing never creates a fake cash
  -- movement and never deletes history; the closing balance is carried
  -- forward explicitly as the opening balance of the new period.
  CREATE TABLE IF NOT EXISTS settlements (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id       INTEGER NOT NULL REFERENCES companies(id),
    employee_id      INTEGER NOT NULL REFERENCES users(id),
    period_start_at  TEXT,
    settled_at       TEXT NOT NULL,
    from_movement_id INTEGER NOT NULL DEFAULT 0,
    to_movement_id   INTEGER NOT NULL DEFAULT 0,
    opening_balance  REAL NOT NULL DEFAULT 0,
    received_total   REAL NOT NULL DEFAULT 0,
    expense_total    REAL NOT NULL DEFAULT 0,
    return_total     REAL NOT NULL DEFAULT 0,
    closing_balance  REAL NOT NULL DEFAULT 0,
    carried_balance  REAL NOT NULL DEFAULT 0,
    note             TEXT NOT NULL DEFAULT '',
    created_by       INTEGER NOT NULL REFERENCES users(id)
  );
  CREATE INDEX IF NOT EXISTS idx_settlements_employee
    ON settlements(employee_id, settled_at);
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

// Migration: profile photo (avatar) per user, stored as a small data URL.
// Old accounts simply have no photo and keep showing their initials.
{
  const cols = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  if (!cols.includes('avatar_data')) {
    db.exec('ALTER TABLE users ADD COLUMN avatar_data TEXT');
  }
}

// Migration (2026-12-18.3/.4): low-balance alert thresholds (per user and
// per company), per-company employee-limit override, and expense approval
// status. The notifications/settlements tables are created above with
// CREATE TABLE IF NOT EXISTS, which also covers old databases. All new
// columns are nullable/defaulted, so old rows keep their exact meaning:
// every pre-approval movement (including old expenses) is 'approved', so
// existing balances do not change. A legacy movements.category column, if
// present in an old database, is simply ignored — never read or returned.
{
  const addColumn = (table, column, ddl) => {
    const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
    if (!cols.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
  };
  addColumn('movements', 'approval_status',
    "approval_status TEXT NOT NULL DEFAULT 'approved'");
  addColumn('movements', 'approval_decided_by', 'approval_decided_by INTEGER');
  addColumn('movements', 'approval_decided_at', 'approval_decided_at TEXT');
  addColumn('movements', 'approval_note', "approval_note TEXT NOT NULL DEFAULT ''");
  db.exec(`UPDATE movements SET approval_status = 'approved'
           WHERE approval_status IS NULL
              OR approval_status NOT IN ('pending','approved','rejected')`);
  addColumn('users', 'low_balance_threshold', 'low_balance_threshold REAL');
  addColumn('companies', 'low_balance_threshold', 'low_balance_threshold REAL');
  addColumn('subscriptions', 'employee_limit', 'employee_limit INTEGER');
  // 2026-12-18.5: custody_requests is created above with
  // CREATE TABLE IF NOT EXISTS (covers old databases); an existing
  // notifications table only needs the link column added.
  addColumn('notifications', 'custody_request_id', 'custody_request_id INTEGER');
  // A company from a very old database might have no subscription row.
  // Give it a fresh 14-day trial from migration time instead of expiring
  // it instantly — no silent cut-off.
  const periodEnd = new Date(Date.now() + TRIAL_DAYS * 86400e3).toISOString();
  db.prepare(`
    INSERT INTO subscriptions (company_id, plan, status, current_period_end, created_at)
    SELECT id, 'trial', 'trialing', ?, ? FROM companies
    WHERE id NOT IN (SELECT company_id FROM subscriptions)`)
    .run(periodEnd, new Date().toISOString());
}

// ---------------------------------------------------------------- helpers
const nowIso = () => new Date().toISOString();
const round2 = (n) => Math.round((Number(n) + Number.EPSILON) * 100) / 100;

class ApiError extends Error {
  constructor(status, message, code = null) {
    super(message); this.status = status; this.code = code;
  }
}
const bad = (msg) => new ApiError(400, msg);
const unauthorized = (msg = 'غير مصرح، سجّل الدخول أولاً') => new ApiError(401, msg);
const forbidden = (msg = 'ليست لديك صلاحية لهذا الإجراء') => new ApiError(403, msg);
const notFound = (msg = 'غير موجود') => new ApiError(404, msg);

// Failed-login throttle: 8 failures per email+IP within 15 minutes locks
// further attempts until the window passes. Success clears the counter.
const loginFailures = new Map();
const LOGIN_MAX_FAILURES = 8;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
function loginKey(email, ip) { return `${email}|${ip || 'unknown'}`; }
function checkLoginThrottle(email, ip) {
  const rec = loginFailures.get(loginKey(email, ip));
  if (rec && Date.now() - rec.firstAt < LOGIN_WINDOW_MS && rec.count >= LOGIN_MAX_FAILURES) {
    throw new ApiError(429, 'محاولات دخول كثيرة غير ناجحة، انتظر 15 دقيقة ثم حاول مرة أخرى');
  }
}
function recordLoginFailure(email, ip) {
  const key = loginKey(email, ip);
  const now = Date.now();
  const rec = loginFailures.get(key);
  if (!rec || now - rec.firstAt >= LOGIN_WINDOW_MS) loginFailures.set(key, { count: 1, firstAt: now });
  else rec.count += 1;
  if (loginFailures.size > 5000) loginFailures.clear();
}
function clearLoginFailures(email, ip) { loginFailures.delete(loginKey(email, ip)); }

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
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400e3).toISOString();
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?,?,?,?)')
    .run(sha256(token), userId, expiresAt, nowIso());
  return { token, expiresAt };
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

function validAvatar(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw bad('الصورة الشخصية غير صحيحة');
  const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=\s]+)$/.exec(value.trim());
  if (!m) throw bad('الصورة الشخصية يجب أن تكون صورة JPEG أو PNG أو WebP');
  const approxBytes = Math.floor((m[2].replace(/\s/g, '').length * 3) / 4);
  if (approxBytes > MAX_AVATAR_BYTES) {
    throw bad('حجم الصورة الشخصية كبير جداً — الحد الأقصى نصف ميجابايت بعد الضغط');
  }
  return value.trim();
}

// serializers
// Currency belongs to the company and is set by the financial manager only;
// every user of the company sees that same currency.
function companyCurrency(companyId) {
  const row = db.prepare('SELECT currency FROM companies WHERE id = ?').get(companyId);
  return (row && row.currency) || 'SAR';
}
// The program owner is a manager whose email matches OHDA_OWNER_EMAIL.
// Employees can never be owner, even if the variable held their email.
const isOwner = (u) => !!OWNER_EMAIL && u.role === 'manager' &&
  String(u.email).toLowerCase() === OWNER_EMAIL;

function activeEmployeeCount(companyId) {
  return db.prepare(
    "SELECT COUNT(*) AS n FROM users WHERE company_id = ? AND role = 'employee' AND active = 1")
    .get(companyId).n;
}
// Full subscription picture with the effective (time-aware) status.
// status = stored status; effectiveStatus folds in the clock:
//   trialing/active/past_due before period end  -> itself, full access
//   period ended, within SUBSCRIPTION_GRACE_DAYS -> 'trial_expired' (trial)
//     or 'past_due' (paid), still FULL access, inGracePeriod = true
//   grace over -> 'expired', accessLevel 'read_only' (login/read/export
//     keep working, creating movements/employees is blocked with a clear
//     message; nothing is deleted)
//   suspended/cancelled (owner action) -> read_only immediately.
function subscriptionInfo(companyId) {
  const sub = db.prepare('SELECT * FROM subscriptions WHERE company_id = ?').get(companyId);
  const plan = sub && PLAN_EMPLOYEE_LIMITS[sub.plan] !== undefined ? sub.plan : 'trial';
  const status = sub ? sub.status : 'trialing';
  const periodEnd = sub ? sub.current_period_end : null;
  const endMs = periodEnd ? Date.parse(periodEnd) : NaN;
  const now = Date.now();
  const graceEndsMs = Number.isNaN(endMs) ? NaN : endMs + SUBSCRIPTION_GRACE_DAYS * 86400e3;
  let effectiveStatus = status;
  let accessLevel = 'full';
  let inGracePeriod = false;
  if (status === 'suspended' || status === 'cancelled') {
    accessLevel = 'read_only';
  } else if (!Number.isNaN(endMs) && now > endMs) {
    if (now <= graceEndsMs) {
      inGracePeriod = true;
      effectiveStatus = plan === 'trial' ? 'trial_expired' : 'past_due';
    } else {
      effectiveStatus = 'expired';
      accessLevel = 'read_only';
    }
  }
  const override = sub && sub.employee_limit !== null && sub.employee_limit !== undefined
    ? sub.employee_limit : null;
  return {
    plan, planLabel: PLAN_LABELS[plan], status, effectiveStatus,
    isTrial: plan === 'trial',
    currentPeriodEnd: periodEnd,
    trialEndsAt: plan === 'trial' ? periodEnd : null,
    daysRemaining: Number.isNaN(endMs) ? null
      : Math.max(0, Math.ceil((endMs - now) / 86400e3)),
    graceEndsAt: Number.isNaN(graceEndsMs) ? null : new Date(graceEndsMs).toISOString(),
    inGracePeriod, accessLevel,
    employeeLimit: override !== null ? override : PLAN_EMPLOYEE_LIMITS[plan],
    employeeLimitOverride: override,
    employeeCount: activeEmployeeCount(companyId),
  };
}
// Block writes that create financial records when the subscription is
// read-only, with an explicit reason — never a silent failure.
function requireWritableSubscription(companyId, user = null) {
  const sub = subscriptionInfo(companyId);
  if (sub.accessLevel === 'read_only') {
    // Employees are still blocked, but are not shown subscription details:
    // they get a generic read-only message and code. Managers keep the
    // explicit subscription reason.
    if (user && user.role === 'employee') {
      throw new ApiError(403,
        'الإضافة متوقفة حالياً والحساب للاطلاع فقط، وبياناتك محفوظة. تواصل مع المدير المالي',
        'company_read_only');
    }
    throw new ApiError(403,
      'انتهت فترة اشتراك الشركة، الحساب الآن للاطلاع والتقارير فقط وبياناتك محفوظة. جدّد الاشتراك لاستئناف الإضافة',
      'subscription_read_only');
  }
  return sub;
}
function requireEmployeeSlot(companyId) {
  const sub = subscriptionInfo(companyId);
  if (sub.employeeLimit !== null && sub.employeeCount >= sub.employeeLimit) {
    throw new ApiError(403,
      `وصلت إلى حد الموظفين في باقتك (${sub.employeeLimit} موظفاً في باقة «${sub.planLabel}»). رقِّ الباقة لإضافة موظفين أكثر`,
      'employee_limit_reached');
  }
  return sub;
}
function publicUser(u) {
  return {
    id: u.id, companyId: u.company_id, role: u.role, name: u.name, email: u.email,
    department: u.department, language: u.language,
    currency: companyCurrency(u.company_id), theme: u.theme,
    mustChangePassword: !!u.must_change_password, active: !!u.active, createdAt: u.created_at,
    avatarDataUrl: u.avatar_data || null,
    isOwner: isOwner(u),
    lowBalanceThreshold: u.low_balance_threshold != null ? round2(u.low_balance_threshold) : null,
  };
}
function publicCompany(c, { manager = false } = {}) {
  if (!c) return null;
  return {
    id: c.id, name: c.name, currency: c.currency || 'SAR', createdAt: c.created_at,
    lowBalanceThreshold: c.low_balance_threshold != null
      ? round2(c.low_balance_threshold) : null,
    // Tax number / commercial registration and the subscription are
    // manager-only data; employees never receive them in any response
    // (me / employee-me / report). Write limits are still enforced
    // server-side for employees — see requireWritableSubscription.
    ...(manager ? {
      taxNumber: c.tax_number || '',
      commercialRegistration: c.commercial_registration || '',
      subscription: subscriptionInfo(c.id),
    } : {}),
  };
}
function publicMovement(m) {
  return {
    id: m.id, companyId: m.company_id, employeeId: m.employee_id,
    employeeName: m.employee_name !== undefined ? m.employee_name : undefined,
    employeeAvatarDataUrl: m.employee_avatar || null,
    type: m.type, amount: round2(m.amount), description: m.description,
    project: m.project,
    supplier: m.supplier, paymentMethod: m.payment_method,
    paymentSource: m.payment_source || 'custody',
    custodyAmount: round2(m.custody_amount != null ? m.custody_amount : m.amount),
    personalAmount: round2(m.personal_amount || 0),
    invoiceNumber: m.invoice_number, hasAttachment: !!m.attachment_data,
    // Expense approval: new expenses start 'pending' (already deducted from
    // the balance); the manager's decision makes them 'approved' (balance
    // unchanged) or 'rejected' (effect removed from every balance/total,
    // movement kept visible). Custody/return/old movements are 'approved'.
    // `status` is an alias of approvalStatus for clients that read either.
    approvalStatus: m.approval_status || 'approved',
    status: m.approval_status || 'approved',
    approvalDecidedBy: m.approval_decided_by != null ? m.approval_decided_by : null,
    approvalDecidedAt: m.approval_decided_at || null,
    approvalNote: m.approval_note || '',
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
// A REJECTED expense counts nowhere in money totals: rejecting returns its
// full effect to the balance automatically, with no fake cash movement and
// no deleted history. Pending and approved expenses both count in full
// (a pending expense is already deducted while it awaits the decision).
const NOT_REJECTED = "COALESCE(approval_status, 'approved') <> 'rejected'";
function totalsFor(where, params) {
  const row = db.prepare(`
    SELECT
      COALESCE(SUM(CASE WHEN type='custody' THEN amount ELSE 0 END),0) AS custody,
      COALESCE(SUM(CASE WHEN type='expense' AND ${NOT_REJECTED} THEN amount ELSE 0 END),0) AS expenses,
      COALESCE(SUM(CASE WHEN type='expense' AND approval_status='approved' THEN amount ELSE 0 END),0) AS approved_expenses,
      COALESCE(SUM(CASE WHEN type='expense' AND approval_status='pending' THEN amount ELSE 0 END),0) AS pending_expenses,
      COALESCE(SUM(CASE WHEN type='expense' AND approval_status='rejected' THEN amount ELSE 0 END),0) AS rejected_expenses,
      COALESCE(SUM(CASE WHEN type='expense' AND approval_status='pending' THEN 1 ELSE 0 END),0) AS pending_count,
      COALESCE(SUM(CASE WHEN type='expense' AND ${NOT_REJECTED} THEN custody_amount ELSE 0 END),0) AS custody_expenses,
      COALESCE(SUM(CASE WHEN type='expense' AND ${NOT_REJECTED} THEN personal_amount ELSE 0 END),0) AS personal_expenses,
      COALESCE(SUM(CASE WHEN type='return'  THEN amount ELSE 0 END),0) AS returns
    FROM movements WHERE ${where}`).get(...params);
  const custody = round2(row.custody), expenses = round2(row.expenses), returns = round2(row.returns);
  const custodyExpenses = round2(row.custody_expenses);
  const personalExpenses = round2(row.personal_expenses);
  return {
    custody, expenses, custodyExpenses, personalExpenses,
    approvedExpenses: round2(row.approved_expenses),
    pendingExpenses: round2(row.pending_expenses),
    rejectedExpenses: round2(row.rejected_expenses),
    pendingApprovalCount: row.pending_count,
    personalDue: personalExpenses, returns,
    balance: round2(custody - expenses - returns),
  };
}
const employeeTotals = (employeeId) => totalsFor('employee_id = ?', [employeeId]);
const employeeBalance = (employeeId) => employeeTotals(employeeId).balance;

function insertMovement({ companyId, employeeId, type, amount, description = '', project = '',
  supplier = '', paymentMethod = '', paymentSource = 'custody',
  custodyAmount = null, personalAmount = null,
  invoiceNumber = '', attachmentData = null, approvalStatus = 'approved', createdBy }) {
  if (custodyAmount === null) custodyAmount = amount;
  if (personalAmount === null) personalAmount = 0;
  const info = db.prepare(`
    INSERT INTO movements (company_id, employee_id, type, amount, description, project,
      supplier, payment_method, payment_source, custody_amount, personal_amount,
      invoice_number, attachment_data, approval_status, created_by, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(companyId, employeeId, type, amount, description, project, supplier,
      paymentMethod, paymentSource, custodyAmount, personalAmount,
      invoiceNumber, attachmentData, approvalStatus, createdBy, nowIso());
  return db.prepare('SELECT * FROM movements WHERE id = ?').get(Number(info.lastInsertRowid));
}
function movementsQuery(where, params, limit = 1000) {
  // balance_after is computed over the employee's FULL history in the inner
  // query (window before the outer filter), so filtered lists — latest
  // expenses, a report period — still show the true running balance.
  return db.prepare(`
    SELECT * FROM (
      SELECT m.*, u.name AS employee_name, u.avatar_data AS employee_avatar,
        SUM(CASE WHEN m.type = 'custody' THEN m.amount
                 WHEN m.type = 'expense'
                  AND COALESCE(m.approval_status, 'approved') = 'rejected' THEN 0
                 ELSE -m.amount END)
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
  const period = currentPeriod(emp.id);
  return {
    id: emp.id, name: emp.name, email: emp.email, department: emp.department,
    avatarDataUrl: emp.avatar_data || null,
    active: !!emp.active, mustChangePassword: !!emp.must_change_password,
    balance: t.balance, custodyTotal: t.custody, expenseTotal: t.expenses,
    custodyExpenseTotal: t.custodyExpenses, personalExpenseTotal: t.personalExpenses,
    personalDue: t.personalDue,
    pendingExpenseTotal: t.pendingExpenses,
    pendingApprovalCount: t.pendingApprovalCount,
    rejectedExpenseTotal: t.rejectedExpenses,
    returnTotal: t.returns, lastMovementAt: last.at || null,
    pendingCustodyRequestCount: db.prepare(
      "SELECT COUNT(*) AS n FROM custody_requests WHERE employee_id = ? AND status = 'pending'")
      .get(emp.id).n,
    currentPeriod: period,
    lastSettlementAt: period.lastSettlementAt,
  };
}

// ---------------------------------------------------------------- notifications
function publicNotification(n) {
  return {
    id: n.id, type: n.type, title: n.title, body: n.body,
    movementId: n.movement_id != null ? n.movement_id : null,
    custodyRequestId: n.custody_request_id != null ? n.custody_request_id : null,
    employeeId: n.employee_id != null ? n.employee_id : null,
    createdAt: n.created_at, readAt: n.read_at || null, isRead: !!n.read_at,
  };
}
function notifyUsers(recipientIds, { companyId, type, title, body, movementId = null,
  custodyRequestId = null, employeeId = null }) {
  const stmt = db.prepare(`
    INSERT INTO notifications (company_id, recipient_user_id, type, title, body,
      movement_id, custody_request_id, employee_id, created_at)
    VALUES (?,?,?,?,?,?,?,?,?)`);
  for (const recipientId of recipientIds) {
    stmt.run(companyId, recipientId, type, title, body, movementId,
      custodyRequestId, employeeId, nowIso());
  }
}
function notifyManagers(companyId, payload) {
  const managers = db.prepare(
    "SELECT id FROM users WHERE company_id = ? AND role = 'manager' AND active = 1")
    .all(companyId).map((r) => r.id);
  notifyUsers(managers, { companyId, ...payload });
}
const amountText = (companyId, amount) => `${round2(amount)} ${companyCurrency(companyId)}`;

// ---------------------------------------------------------------- custody requests
function publicCustodyRequest(cr) {
  return {
    id: cr.id, companyId: cr.company_id, employeeId: cr.employee_id,
    employeeName: cr.employee_name !== undefined ? cr.employee_name : undefined,
    employeeAvatarDataUrl: cr.employee_avatar || null,
    amount: round2(cr.amount), description: cr.description,
    status: cr.status,
    decisionNote: cr.decision_note || '',
    decidedBy: cr.decided_by != null ? cr.decided_by : null,
    decidedByName: cr.decided_by_name || null,
    decidedAt: cr.decided_at || null,
    // Legacy link to a movement created by pre-2026-12-18.6 approvals.
    // New approvals create NO movement, so this stays null. Both names
    // carry the same id for compatibility.
    movementId: cr.created_movement_id != null ? cr.created_movement_id : null,
    createdMovementId: cr.created_movement_id != null ? cr.created_movement_id : null,
    createdAt: cr.created_at,
  };
}
function custodyRequestsQuery(where, params, limit = 200) {
  return db.prepare(`
    SELECT cr.*, u.name AS employee_name, u.avatar_data AS employee_avatar,
           d.name AS decided_by_name
    FROM custody_requests cr
    JOIN users u ON u.id = cr.employee_id
    LEFT JOIN users d ON d.id = cr.decided_by
    WHERE ${where} ORDER BY cr.created_at DESC, cr.id DESC LIMIT ?`)
    .all(...params, limit).map(publicCustodyRequest);
}
function getCustodyRequest(id) {
  return custodyRequestsQuery('cr.id = ?', [id], 1)[0] || null;
}
const pendingCustodyRequestCountFor = (where, params) => db.prepare(
  `SELECT COUNT(*) AS n FROM custody_requests WHERE ${where} AND status = 'pending'`)
  .get(...params).n;

// ---------------------------------------------------------------- settlements / periods
function publicSettlement(s) {
  return {
    id: s.id, companyId: s.company_id, employeeId: s.employee_id,
    periodStartAt: s.period_start_at || null, settledAt: s.settled_at,
    fromMovementId: s.from_movement_id, toMovementId: s.to_movement_id,
    openingBalance: round2(s.opening_balance),
    receivedTotal: round2(s.received_total),
    expenseTotal: round2(s.expense_total),
    returnTotal: round2(s.return_total),
    closingBalance: round2(s.closing_balance),
    carriedBalance: round2(s.carried_balance),
    note: s.note || '', createdBy: s.created_by,
  };
}
function lastSettlement(employeeId) {
  return db.prepare(
    'SELECT * FROM settlements WHERE employee_id = ? ORDER BY id DESC LIMIT 1')
    .get(employeeId) || null;
}
function settlementsFor(where, params, limit = 200) {
  return db.prepare(
    `SELECT * FROM settlements WHERE ${where} ORDER BY settled_at DESC, id DESC LIMIT ?`)
    .all(...params, limit).map(publicSettlement);
}
// The current (open) period: movements after the last settlement's cutoff,
// opened by the carried balance that settlement recorded explicitly.
// Overall balance is unchanged by settling: carried + new movements equals
// the all-history balance, because no cash movement is invented.
function currentPeriod(employeeId) {
  const last = lastSettlement(employeeId);
  const cutoff = last ? last.to_movement_id : 0;
  const openingBalance = last ? round2(last.carried_balance) : 0;
  const t = totalsFor('employee_id = ? AND id > ?', [employeeId, cutoff]);
  const first = db.prepare(
    'SELECT MIN(created_at) AS at FROM movements WHERE employee_id = ? AND id > ?')
    .get(employeeId, cutoff);
  return {
    openingBalance,
    custody: t.custody, expenses: t.expenses, returns: t.returns,
    custodyExpenses: t.custodyExpenses, personalExpenses: t.personalExpenses,
    personalDue: t.personalDue,
    pendingExpenses: t.pendingExpenses, rejectedExpenses: t.rejectedExpenses,
    pendingApprovalCount: t.pendingApprovalCount,
    balance: round2(openingBalance + t.balance),
    startedAt: last ? last.settled_at : (first.at || null),
    lastSettlementId: last ? last.id : null,
    lastSettlementAt: last ? last.settled_at : null,
  };
}

// ---------------------------------------------------------------- alerts
// Effective low-balance threshold: the user's own preference wins, then the
// company setting (manager), then 0. Alert fires when balance <= threshold.
function effectiveThreshold(user) {
  if (user.low_balance_threshold != null) return round2(user.low_balance_threshold);
  const company = db.prepare('SELECT low_balance_threshold FROM companies WHERE id = ?')
    .get(user.company_id);
  if (company && company.low_balance_threshold != null) {
    return round2(company.low_balance_threshold);
  }
  return 0;
}
function validThreshold(value) {
  if (value === null || value === '') return null; // clear the setting
  const n = typeof value === 'string' ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0 || n > 1e12) {
    throw bad('حد الرصيد المنخفض يجب أن يكون رقماً لا يقل عن صفر، أو null لإلغائه');
  }
  return round2(n);
}
function employeeAlerts(emp, threshold) {
  const alerts = [];
  const balance = employeeBalance(emp.id);
  if (balance <= threshold) {
    alerts.push({
      type: 'low_balance', severity: balance < 0 ? 'critical' : 'warning',
      title: 'رصيد عهدة منخفض',
      message: `رصيد عهدة ${emp.name} الآن ${balance} وهو عند حد التنبيه ${threshold} أو أقل`,
      employeeId: emp.id, employeeName: emp.name, balance, threshold,
    });
  }
  // Expense with no document at all (no attachment and no invoice number)
  // older than 7 days.
  const cutoff = new Date(Date.now() - MISSING_ATTACHMENT_DAYS * 86400e3).toISOString();
  const missing = db.prepare(`
    SELECT * FROM movements
    WHERE employee_id = ? AND type = 'expense'
      AND COALESCE(approval_status, 'approved') <> 'rejected'
      AND attachment_data IS NULL
      AND invoice_number = '' AND created_at < ?
    ORDER BY created_at ASC LIMIT 50`).all(emp.id, cutoff);
  for (const m of missing) {
    alerts.push({
      type: 'missing_attachment', severity: 'warning',
      title: 'مصروف بلا مستند',
      message: `مصروف ${round2(m.amount)}${m.supplier ? ` لدى ${m.supplier}` : ''} منذ أكثر من ${MISSING_ATTACHMENT_DAYS} أيام بلا مرفق ولا رقم فاتورة`,
      employeeId: emp.id, employeeName: emp.name, movementId: m.id,
      amount: round2(m.amount), createdAt: m.created_at,
      ageDays: Math.floor((Date.now() - Date.parse(m.created_at)) / 86400e3),
    });
  }
  // Current period open 30+ days, custody was received in it, and money is
  // still outstanding (balance != 0) without a settlement closing it.
  const period = currentPeriod(emp.id);
  if (period.startedAt && period.custody > 0 && period.balance !== 0) {
    const ageDays = Math.floor((Date.now() - Date.parse(period.startedAt)) / 86400e3);
    if (ageDays >= STALE_CUSTODY_DAYS) {
      alerts.push({
        type: 'stale_unsettled_custody', severity: 'warning',
        title: 'عهدة غير مسوّاة منذ فترة طويلة',
        message: `عهدة ${emp.name} مفتوحة منذ ${ageDays} يوماً دون تسوية، والمتبقي ${period.balance}`,
        employeeId: emp.id, employeeName: emp.name, balance: period.balance,
        since: period.startedAt, ageDays,
      });
    }
  }
  return alerts;
}
function subscriptionAlerts(companyId) {
  const sub = subscriptionInfo(companyId);
  const alerts = [];
  if (sub.accessLevel === 'read_only') {
    alerts.push({
      type: 'subscription_read_only', severity: 'critical',
      title: 'الاشتراك منتهٍ — وضع الاطلاع فقط',
      message: 'بيانات الشركة محفوظة ويمكن الاطلاع على التقارير وتصديرها، لكن إضافة حركات أو موظفين متوقفة حتى التجديد',
      effectiveStatus: sub.effectiveStatus, currentPeriodEnd: sub.currentPeriodEnd,
    });
  } else if (sub.inGracePeriod) {
    alerts.push({
      type: 'subscription_grace_period', severity: 'warning',
      title: sub.isTrial ? 'انتهت التجربة — فترة سماح' : 'انتهت فترة الاشتراك — فترة سماح',
      message: `العمل مستمر بكامل الصلاحيات خلال فترة السماح حتى ${sub.graceEndsAt}، وبعدها يصبح الحساب للاطلاع فقط حتى التجديد`,
      effectiveStatus: sub.effectiveStatus, graceEndsAt: sub.graceEndsAt,
    });
  } else if (sub.daysRemaining !== null && sub.daysRemaining <= 3) {
    alerts.push({
      type: 'subscription_expiring_soon', severity: 'warning',
      title: sub.isTrial ? 'التجربة تنتهي قريباً' : 'الاشتراك ينتهي قريباً',
      message: `متبقي ${sub.daysRemaining} يوم على انتهاء ${sub.isTrial ? 'التجربة' : 'الاشتراك'}، تليها فترة سماح ${SUBSCRIPTION_GRACE_DAYS} أيام بكامل الصلاحيات`,
      effectiveStatus: sub.effectiveStatus, daysRemaining: sub.daysRemaining,
      currentPeriodEnd: sub.currentPeriodEnd,
    });
  }
  return alerts;
}

// ---------------------------------------------------------------- expense warnings
// Non-blocking warnings computed BEFORE inserting an expense; the expense
// is always saved as 'pending' approval and deducted immediately.
// Rejected expenses are ignored as history here: a rejected purchase does
// not make its re-submission a "duplicate", nor skew the average.
function expenseWarnings(employeeId, { amount, supplier, invoiceNumber }) {
  const warnings = [];
  const since = new Date(Date.now() - DUPLICATE_WINDOW_DAYS * 86400e3).toISOString();
  if (supplier) {
    const dup = db.prepare(`
      SELECT * FROM movements
      WHERE employee_id = ? AND type = 'expense'
        AND COALESCE(approval_status, 'approved') <> 'rejected'
        AND ABS(amount - ?) < 0.005
        AND LOWER(TRIM(supplier)) = LOWER(TRIM(?)) AND created_at >= ?
      ORDER BY created_at DESC LIMIT 1`).get(employeeId, amount, supplier, since);
    if (dup) {
      warnings.push({
        type: 'possible_duplicate',
        message: `يوجد مصروف سابق بنفس المبلغ ${amount} لدى نفس المورد «${supplier}» خلال آخر ${DUPLICATE_WINDOW_DAYS} أيام — تأكد أنه ليس تكراراً`,
        movementId: dup.id, amount, supplier, createdAt: dup.created_at,
      });
    }
  }
  if (invoiceNumber) {
    const dupInv = db.prepare(`
      SELECT * FROM movements
      WHERE employee_id = ? AND type = 'expense'
        AND COALESCE(approval_status, 'approved') <> 'rejected'
        AND invoice_number = ?
      ORDER BY created_at DESC LIMIT 1`).get(employeeId, invoiceNumber);
    if (dupInv) {
      warnings.push({
        type: 'duplicate_invoice',
        message: `رقم الفاتورة «${invoiceNumber}» مسجّل من قبل في مصروف سابق — تأكد أنه ليس تكراراً`,
        movementId: dupInv.id, invoiceNumber, createdAt: dupInv.created_at,
      });
    }
  }
  const stats = db.prepare(`
    SELECT COUNT(*) AS n, AVG(amount) AS avg FROM movements
    WHERE employee_id = ? AND type = 'expense'
      AND COALESCE(approval_status, 'approved') <> 'rejected'`).get(employeeId);
  if (stats.n >= 3 && stats.avg > 0 && amount > 3 * stats.avg) {
    warnings.push({
      type: 'unusual_amount',
      message: `مبلغ ${amount} أكبر بكثير من متوسط مصروفاتك (${round2(stats.avg)}) — تم الحفظ، تأكد من المبلغ`,
      amount, averageAmount: round2(stats.avg),
      ratio: round2(amount / stats.avg), sampleCount: stats.n,
    });
  }
  return warnings;
}

// ---------------------------------------------------------------- accounting export
// Double-entry rows per movement; debits always equal credits per entry.
// The payment-source split is honoured here as documentation: the personal
// part of an expense is credited to employee payables, not to custody.
function accountingEntries(movements) {
  const rows = [];
  let rejectedExcludedCount = 0;
  let rejectedExcludedAmount = 0;
  for (const m of movements) {
    // A rejected expense posts nothing to accounting (its effect was
    // returned to the balance); it stays visible in the standard report.
    // Pending expenses DO post, matching the balance they already reduced,
    // and carry approvalStatus so the accountant can see they await a decision.
    if (m.type === 'expense' && m.approvalStatus === 'rejected') {
      rejectedExcludedCount += 1;
      rejectedExcludedAmount = round2(rejectedExcludedAmount + m.amount);
      continue;
    }
    const base = {
      entryId: m.id, movementId: m.id, date: m.createdAt, type: m.type,
      employeeId: m.employeeId, employeeName: m.employeeName || '',
      description: m.description, project: m.project,
      supplier: m.supplier, invoiceNumber: m.invoiceNumber,
      approvalStatus: m.approvalStatus,
    };
    const custodyAccount = `عهد الموظفين — ${m.employeeName || m.employeeId}`;
    if (m.type === 'custody') {
      rows.push({ ...base, account: custodyAccount, debit: m.amount, credit: 0 });
      rows.push({ ...base, account: 'الصندوق / البنك', debit: 0, credit: m.amount });
    } else if (m.type === 'return') {
      rows.push({ ...base, account: 'الصندوق / البنك', debit: m.amount, credit: 0 });
      rows.push({ ...base, account: custodyAccount, debit: 0, credit: m.amount });
    } else { // expense
      const expenseAccount = 'مصروفات تشغيلية';
      rows.push({ ...base, account: expenseAccount, debit: m.amount, credit: 0 });
      if (m.custodyAmount > 0) {
        rows.push({ ...base, account: custodyAccount, debit: 0, credit: m.custodyAmount });
      }
      if (m.personalAmount > 0) {
        rows.push({
          ...base, account: `مستحقات موظفين — ${m.employeeName || m.employeeId}`,
          debit: 0, credit: m.personalAmount,
        });
      }
    }
  }
  const debit = round2(rows.reduce((s, r) => s + r.debit, 0));
  const credit = round2(rows.reduce((s, r) => s + r.credit, 0));
  return {
    entries: rows,
    totals: { debit, credit, balanced: debit === credit },
    rejectedExcluded: { count: rejectedExcludedCount, amount: rejectedExcludedAmount },
  };
}

// Shared from/to parsing: a bare YYYY-MM-DD `to` is inclusive of that day.
function dateRangeClauses(query, prefix = 'm.') {
  const clauses = [];
  const params = [];
  const from = query.get('from');
  const to = query.get('to');
  if (from) {
    const fromIso = /^\d{4}-\d{2}-\d{2}$/.test(from) ? `${from}T00:00:00.000Z` : from;
    if (Number.isNaN(Date.parse(fromIso))) throw bad('تاريخ البداية غير صحيح');
    clauses.push(`${prefix}created_at >= ?`);
    params.push(new Date(fromIso).toISOString());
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
    clauses.push(`${prefix}created_at < ?`);
    params.push(toExclusive.toISOString());
  }
  return { clauses, params };
}
const escapeLike = (s) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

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
  // Sliding renewal: an active session never dies from mere idleness
  // between uses — once less than half its life remains, any authenticated
  // request extends it to a full SESSION_DAYS from now. Sessions are only
  // ever removed by logout, password reset, account disabling, or expiry
  // after SESSION_DAYS without a single request. Nothing here wipes data.
  const remainingMs = new Date(session.expires_at).getTime() - Date.now();
  if (remainingMs < (SESSION_DAYS * 86400e3) / 2) {
    session.expires_at = new Date(Date.now() + SESSION_DAYS * 86400e3).toISOString();
    db.prepare('UPDATE sessions SET expires_at = ? WHERE id = ?')
      .run(session.expires_at, session.id);
  }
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

route('GET', '/api/health', () => ({ ok: true, app: 'Ohda', version: SERVER_VERSION }), { auth: false });
route('GET', '/', () => ({ ok: true, app: 'Ohda', version: SERVER_VERSION }), { auth: false });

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
  const session = createSession(user.id);
  return {
    status: 201,
    data: {
      token: session.token, sessionExpiresAt: session.expiresAt,
      user: publicUser(user), company: publicCompany(company, { manager: true }),
    },
  };
}, { auth: false });

route('POST', '/api/auth/login', ({ body, ip }) => {
  const email = validEmail(body);
  if (typeof body.password !== 'string' || !body.password) throw bad('كلمة المرور مطلوبة');
  checkLoginThrottle(email, ip);
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !verifyPassword(body.password, user.password_hash)) {
    recordLoginFailure(email, ip);
    throw unauthorized('البريد أو كلمة المرور غير صحيحة');
  }
  clearLoginFailures(email, ip);
  if (!user.active) throw forbidden('الحساب معطّل، تواصل مع المدير المالي');
  const session = createSession(user.id);
  return { token: session.token, sessionExpiresAt: session.expiresAt, user: publicUser(user) };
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

// Profile photo: each account manages only its own photo. The photo is
// returned only inside the owner's company (own profile, the manager's
// employee list/page, latest expenses and movement details of that
// company) — there is no endpoint to fetch another company's user, so
// photos never leak across companies.
route('PUT', '/api/me/avatar', ({ body, user }) => {
  const avatar = validAvatar(body.avatarDataUrl ?? body.avatar_data_url);
  if (!avatar) throw bad('اختر صورة شخصية أولاً');
  db.prepare('UPDATE users SET avatar_data = ? WHERE id = ?').run(avatar, user.id);
  const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  return { ok: true, user: publicUser(fresh) };
});

route('DELETE', '/api/me/avatar', ({ user }) => {
  db.prepare('UPDATE users SET avatar_data = NULL WHERE id = ?').run(user.id);
  const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  return { ok: true, user: publicUser(fresh) };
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
  // Personal low-balance alert threshold (null clears it; the company
  // setting then applies). Every user may set their own preference.
  const threshold = body.lowBalanceThreshold !== undefined
    ? validThreshold(body.lowBalanceThreshold) : user.low_balance_threshold;
  db.prepare(
    'UPDATE users SET language = ?, currency = ?, theme = ?, low_balance_threshold = ? WHERE id = ?')
    .run(language, currency, theme, threshold, user.id);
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
  const threshold = effectiveThreshold(user);
  const unread = db.prepare(
    'SELECT COUNT(*) AS n FROM notifications WHERE recipient_user_id = ? AND read_at IS NULL')
    .get(user.id).n;
  const pendingCustodyRequests = custodyRequestsQuery(
    "cr.company_id = ? AND cr.status = 'pending'", [user.company_id], 200);
  const pendingCustodyRequestCount =
    pendingCustodyRequestCountFor('company_id = ?', [user.company_id]);
  return {
    company: publicCompany(company, { manager: true }),
    totals: { ...t, employees: employees.length, pendingCustodyRequestCount },
    employees: employees.map(employeeSummary),
    latestExpenses: movementsQuery("m.company_id = ? AND m.type = 'expense'",
      [user.company_id], 50),
    // Expenses awaiting this manager's decision (already deducted from
    // balances), oldest decision queue first in the UI by createdAt.
    pendingApprovals: movementsQuery(
      "m.company_id = ? AND m.type = 'expense' AND m.approval_status = 'pending'",
      [user.company_id], 200),
    // Employee custody requests awaiting this manager's decision. They
    // move no money until approved (approval creates the custody movement).
    pendingCustodyRequests,
    pendingCustodyRequestCount,
    pendingCustodyRequestsCount: pendingCustodyRequestCount,
    alerts: [
      ...subscriptionAlerts(user.company_id),
      ...employees.flatMap((emp) => employeeAlerts(emp, threshold)),
    ],
    settings: {
      lowBalanceThreshold: user.low_balance_threshold != null
        ? round2(user.low_balance_threshold) : null,
      companyLowBalanceThreshold: company.low_balance_threshold != null
        ? round2(company.low_balance_threshold) : null,
      effectiveLowBalanceThreshold: threshold,
    },
    unreadNotifications: unread,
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
  // Company-wide low-balance alert threshold, manager only (null clears).
  const threshold = body.lowBalanceThreshold !== undefined
    ? validThreshold(body.lowBalanceThreshold) : company.low_balance_threshold;
  db.prepare(
    `UPDATE companies SET name = ?, currency = ?, tax_number = ?,
       commercial_registration = ?, low_balance_threshold = ? WHERE id = ?`)
    .run(name, currency, taxNumber, commercialRegistration, threshold, user.company_id);
  const fresh = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  return { company: publicCompany(fresh, { manager: true }) };
});

route('POST', '/api/manager/employees', ({ body, user }) => {
  requireManager(user);
  requireWritableSubscription(user.company_id);
  requireEmployeeSlot(user.company_id);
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
      const movement = insertMovement({
        companyId: user.company_id, employeeId: employee.id, type: 'custody',
        amount: firstCustody, description: firstDesc, createdBy: user.id,
      });
      notifyUsers([employee.id], {
        companyId: user.company_id, type: 'custody_added', title: 'عهدة جديدة',
        body: `أضاف المدير المالي عهدة ${amountText(user.company_id, firstCustody)} — ${firstDesc}`,
        movementId: movement.id, employeeId: employee.id,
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
  requireWritableSubscription(user.company_id);
  const employeeId = Number(body.employeeId);
  if (!Number.isInteger(employeeId)) throw bad('معرّف الموظف مطلوب');
  const employee = getCompanyEmployee(user.company_id, employeeId);
  const amount = validAmount(body.amount);
  const description = optString(body, 'description', { fallback: 'عهدة' }) || 'عهدة';
  let movement;
  db.exec('BEGIN');
  try {
    movement = insertMovement({
      companyId: user.company_id, employeeId: employee.id, type: 'custody',
      amount, description, createdBy: user.id,
    });
    notifyUsers([employee.id], {
      companyId: user.company_id, type: 'custody_added', title: 'عهدة جديدة',
      body: `أضاف المدير المالي عهدة ${amountText(user.company_id, amount)} — ${description}`,
      movementId: movement.id, employeeId: employee.id,
    });
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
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
    settlements: settlementsFor('employee_id = ?', [employee.id]),
    custodyRequests: custodyRequestsQuery('cr.employee_id = ?', [employee.id]),
    pendingCustodyRequestCount:
      pendingCustodyRequestCountFor('employee_id = ?', [employee.id]),
    currentPeriod: currentPeriod(employee.id),
    alerts: employeeAlerts(employee, effectiveThreshold(user)),
  };
});

// Settle / close an employee's custody period. Accounting design:
// a settlement is a SNAPSHOT report of the period since the previous
// settlement (received / expenses / returns / remaining), cut off at the
// latest movement id. It creates NO cash movement and deletes NOTHING.
// The remaining balance is carried forward explicitly: the new period
// opens with openingBalance = carriedBalance (positive = still holding
// company money, negative = spent beyond custody), so the employee's
// overall balance is identical before and after settling. Movements
// inside a closed period can no longer be deleted (see DELETE route).
route('POST', '/api/manager/employees/:id/settle', ({ body, params, user }) => {
  requireManager(user);
  requireWritableSubscription(user.company_id);
  const employee = getCompanyEmployee(user.company_id, Number(params.id));
  const note = optString(body, 'note', { max: 500 });
  const last = lastSettlement(employee.id);
  const cutoff = last ? last.to_movement_id : 0;
  const periodMovements = db.prepare(
    'SELECT COUNT(*) AS n, MAX(id) AS max_id, MIN(created_at) AS first_at ' +
    'FROM movements WHERE employee_id = ? AND id > ?').get(employee.id, cutoff);
  if (!periodMovements.n) {
    throw new ApiError(409, 'لا توجد حركات جديدة منذ آخر تسوية لتسويتها', 'nothing_to_settle');
  }
  // A period cannot close over undecided expenses: the snapshot would be
  // falsified by a later rejection. Decide them first, then settle.
  // (Rejected expenses in the period are fine — totalsFor excludes them.)
  const pendingInPeriod = db.prepare(
    `SELECT COUNT(*) AS n FROM movements
     WHERE employee_id = ? AND id > ? AND type = 'expense'
       AND approval_status = 'pending'`).get(employee.id, cutoff);
  if (pendingInPeriod.n > 0) {
    throw new ApiError(409,
      `توجد ${pendingInPeriod.n} مصروفات بانتظار اعتمادك لهذا الموظف — اعتمدها أو ارفضها أولاً ثم سوِّ العهدة`,
      'pending_approvals_exist');
  }
  const openingBalance = last ? round2(last.carried_balance) : 0;
  const t = totalsFor('employee_id = ? AND id > ?', [employee.id, cutoff]);
  const closingBalance = round2(openingBalance + t.balance);
  const settledAt = nowIso();
  let settlement;
  db.exec('BEGIN');
  try {
    const info = db.prepare(`
      INSERT INTO settlements (company_id, employee_id, period_start_at, settled_at,
        from_movement_id, to_movement_id, opening_balance, received_total,
        expense_total, return_total, closing_balance, carried_balance, note, created_by)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(user.company_id, employee.id,
        last ? last.settled_at : periodMovements.first_at, settledAt,
        cutoff, periodMovements.max_id, openingBalance, t.custody, t.expenses,
        t.returns, closingBalance, closingBalance, note, user.id);
    settlement = db.prepare('SELECT * FROM settlements WHERE id = ?')
      .get(Number(info.lastInsertRowid));
    notifyUsers([employee.id], {
      companyId: user.company_id, type: 'settlement_closed', title: 'تمت تسوية عهدتك',
      body: `أقفل المدير المالي فترة عهدتك: مستلم ${amountText(user.company_id, t.custody)}، مصروف ${amountText(user.company_id, t.expenses)}، مرجع ${amountText(user.company_id, t.returns)}، والمرحّل للفترة الجديدة ${amountText(user.company_id, closingBalance)}`,
      employeeId: employee.id,
    });
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return {
    status: 201,
    data: {
      settlement: publicSettlement(settlement),
      balance: employeeBalance(employee.id),
      currentPeriod: currentPeriod(employee.id),
    },
  };
});

// Manager search: by PROJECT NAME only (the movement `project` field,
// substring, case-insensitive for Latin), inside their own company only.
// `q` is accepted as a deprecated alias for `project` so an older client
// search box still searches project names; every other former filter
// (supplier/category/type/employeeId/from/to) is ignored, never applied.
// An empty project returns the company's movements (newest first, capped
// by limit). Rejected expenses appear in the list with their status but
// count nothing in totals; pending expenses count in full.
route('GET', '/api/manager/search', ({ query, user }) => {
  requireManager(user);
  const project = (query.get('project') ?? query.get('q') ?? '').trim();
  const clauses = ['m.company_id = ?'];
  const params = [user.company_id];
  if (project) {
    clauses.push("m.project LIKE ? ESCAPE '\\'");
    params.push(`%${escapeLike(project)}%`);
  }
  let limit = Number(query.get('limit') || 200);
  if (!Number.isInteger(limit) || limit < 1) limit = 200;
  limit = Math.min(limit, 1000);
  const where = clauses.join(' AND ');
  const movements = movementsQuery(where, params, limit);
  const countRow = db.prepare(
    `SELECT COUNT(*) AS n FROM movements m WHERE ${where}`).get(...params);
  const t = totalsFor(where.replaceAll('m.', ''), params);
  return {
    movements, count: countRow.n, limit, project,
    totals: {
      custody: t.custody, expenses: t.expenses, returns: t.returns,
      balance: t.balance,
      pendingExpenses: t.pendingExpenses,
      rejectedExpenses: t.rejectedExpenses,
      pendingApprovalCount: t.pendingApprovalCount,
    },
  };
});

// ---- expense approval (manager decision)
// POST /api/manager/movements/:id/approval  { decision: 'approved'|'rejected', note? }
// (`approvalStatus` is accepted as an alias key for decision.)
// Only a manager of the SAME company may decide (another company's
// movement is 404, an employee is 403). Only a PENDING expense can be
// decided: a second decision, or deciding custody/return, is 409 — a
// decision is final and history is never deleted or rewritten.
// Approving changes no balance (the pending expense was already deducted).
// Rejecting flips the status and every derived balance/total/report then
// excludes the expense, returning its full effect automatically — no fake
// cash movement is created. The employee is notified either way.
route('POST', '/api/manager/movements/:id/approval', ({ body, params, user }) => {
  requireManager(user);
  const decision = body.decision ?? body.approvalStatus ?? body.status;
  if (!['approved', 'rejected'].includes(decision)) {
    throw bad('قرار الاعتماد يجب أن يكون approved أو rejected');
  }
  const note = optString(body, 'note', { max: 500 });
  const m = db.prepare('SELECT * FROM movements WHERE id = ? AND company_id = ?')
    .get(Number(params.id), user.company_id);
  if (!m) throw notFound('الحركة غير موجودة');
  if (m.type !== 'expense') {
    throw new ApiError(409, 'الاعتماد للمصروفات فقط', 'not_an_expense');
  }
  if ((m.approval_status || 'approved') !== 'pending') {
    throw new ApiError(409,
      m.approval_status === 'approved'
        ? 'هذا المصروف معتمد من قبل ولا يمكن تغيير القرار'
        : 'هذا المصروف مرفوض من قبل ولا يمكن تغيير القرار',
      'approval_already_decided');
  }
  requireWritableSubscription(user.company_id);
  const settled = db.prepare(
    'SELECT MAX(to_movement_id) AS cutoff FROM settlements WHERE employee_id = ?')
    .get(m.employee_id);
  if (settled.cutoff && m.id <= settled.cutoff) {
    throw new ApiError(409,
      'هذه الحركة ضمن فترة عهدة مقفلة بالتسوية ولا يمكن تغيير اعتمادها',
      'movement_settled');
  }
  const employee = db.prepare('SELECT * FROM users WHERE id = ?').get(m.employee_id);
  let movement;
  db.exec('BEGIN');
  try {
    // The pending guard in the UPDATE makes a double decision impossible
    // even if two requests race.
    const info = db.prepare(
      `UPDATE movements
       SET approval_status = ?, approval_decided_by = ?,
           approval_decided_at = ?, approval_note = ?
       WHERE id = ? AND approval_status = 'pending'`)
      .run(decision, user.id, nowIso(), note, m.id);
    if (Number(info.changes) !== 1) {
      throw new ApiError(409, 'تم البت في هذا المصروف من قبل', 'approval_already_decided');
    }
    movement = db.prepare(
      `SELECT m.*, u.name AS employee_name, u.avatar_data AS employee_avatar
       FROM movements m JOIN users u ON u.id = m.employee_id WHERE m.id = ?`)
      .get(m.id);
    const balance = employeeBalance(m.employee_id);
    notifyUsers([m.employee_id], {
      companyId: user.company_id,
      type: decision === 'approved' ? 'expense_approved' : 'expense_rejected',
      title: decision === 'approved' ? 'تم اعتماد مصروفك' : 'تم رفض مصروفك',
      body: decision === 'approved'
        ? `اعتمد المدير المالي مصروفك ${amountText(user.company_id, m.amount)}${m.description ? ` — ${m.description}` : ''}، ورصيد عهدتك الآن ${amountText(user.company_id, balance)}`
        : `رفض المدير المالي مصروفك ${amountText(user.company_id, m.amount)}${m.description ? ` — ${m.description}` : ''}${note ? `، السبب: ${note}` : ''}، وعاد أثره إلى رصيدك الذي أصبح ${amountText(user.company_id, balance)}`,
      movementId: m.id, employeeId: m.employee_id,
    });
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  const totals = employeeTotals(m.employee_id);
  return {
    movement: publicMovement(movement),
    balance: totals.balance, totals,
    employee: employee ? employeeSummary(employee) : null,
  };
});

// Approval queue / decision history for the manager's own company.
// GET /api/manager/approvals?status=pending|approved|rejected|all (default pending)
route('GET', '/api/manager/approvals', ({ query, user }) => {
  requireManager(user);
  const status = (query.get('status') || 'pending').toLowerCase();
  if (!['pending', 'approved', 'rejected', 'all'].includes(status)) {
    throw bad('حالة الاعتماد يجب أن تكون pending أو approved أو rejected أو all');
  }
  let limit = Number(query.get('limit') || 200);
  if (!Number.isInteger(limit) || limit < 1) limit = 200;
  limit = Math.min(limit, 1000);
  const clauses = ["m.company_id = ?", "m.type = 'expense'"];
  const params = [user.company_id];
  if (status !== 'all') { clauses.push('m.approval_status = ?'); params.push(status); }
  const where = clauses.join(' AND ');
  const movements = movementsQuery(where, params, limit);
  const countRow = db.prepare(
    `SELECT COUNT(*) AS n FROM movements m WHERE ${where}`).get(...params);
  return { movements, count: countRow.n, status, limit };
});

// ---- employee custody requests (manager decision)
// GET /api/manager/custody-requests?status=pending|approved|rejected|all
// (default pending, the decision queue; own company only)
route('GET', '/api/manager/custody-requests', ({ query, user }) => {
  requireManager(user);
  const status = (query.get('status') || 'pending').toLowerCase();
  if (!['pending', 'approved', 'rejected', 'all'].includes(status)) {
    throw bad('حالة طلب العهدة يجب أن تكون pending أو approved أو rejected أو all');
  }
  let limit = Number(query.get('limit') || 200);
  if (!Number.isInteger(limit) || limit < 1) limit = 200;
  limit = Math.min(limit, 1000);
  const clauses = ['cr.company_id = ?'];
  const params = [user.company_id];
  if (status !== 'all') { clauses.push('cr.status = ?'); params.push(status); }
  const where = clauses.join(' AND ');
  const custodyRequests = custodyRequestsQuery(where, params, limit);
  const countRow = db.prepare(
    `SELECT COUNT(*) AS n FROM custody_requests cr WHERE ${where}`).get(...params);
  return {
    custodyRequests, count: countRow.n, status, limit,
    pendingCustodyRequestCount:
      pendingCustodyRequestCountFor('company_id = ?', [user.company_id]),
  };
});

// POST /api/manager/custody-requests/:id/decision
//   { decision: 'approved'|'rejected', note? }  (`status` alias accepted)
// Only a manager of the SAME company may decide (another company's request
// is 404, an employee is 403). Only a PENDING request can be decided — a
// second decision is 409. NEITHER decision creates a movement or changes
// the balance: approval only records that the manager knows of the request
// and will transfer custody (possibly less than requested); he adds the
// custody manually with the actual amount. The employee is notified either
// way. Blocked while the company subscription is read-only.
route('POST', '/api/manager/custody-requests/:id/decision', ({ body, params, user }) => {
  requireManager(user);
  const decision = body.decision ?? body.status;
  if (!['approved', 'rejected'].includes(decision)) {
    throw bad('قرار طلب العهدة يجب أن يكون approved أو rejected');
  }
  const note = optString(body, 'note', { max: 500 });
  const cr = db.prepare(
    'SELECT * FROM custody_requests WHERE id = ? AND company_id = ?')
    .get(Number(params.id), user.company_id);
  if (!cr) throw notFound('طلب العهدة غير موجود');
  if (cr.status !== 'pending') {
    throw new ApiError(409,
      cr.status === 'approved'
        ? 'طلب العهدة هذا معتمد من قبل ولا يمكن تغيير القرار'
        : 'طلب العهدة هذا مرفوض من قبل ولا يمكن تغيير القرار',
      'custody_request_already_decided');
  }
  requireWritableSubscription(user.company_id, user);
  const employee = db.prepare('SELECT * FROM users WHERE id = ?').get(cr.employee_id);
  db.exec('BEGIN');
  try {
    // The pending guard in the UPDATE claims the request atomically, so
    // two racing decisions cannot both be recorded.
    const info = db.prepare(
      `UPDATE custody_requests
       SET status = ?, decided_by = ?, decided_at = ?, decision_note = ?
       WHERE id = ? AND status = 'pending'`)
      .run(decision, user.id, nowIso(), note, cr.id);
    if (Number(info.changes) !== 1) {
      throw new ApiError(409, 'تم البت في طلب العهدة هذا من قبل',
        'custody_request_already_decided');
    }
    // Approval adds NOTHING automatically: no movement, no balance change.
    // The manager transfers and then adds the custody manually with the
    // actual amount (which may be less than requested).
    const balance = employeeBalance(cr.employee_id);
    notifyUsers([cr.employee_id], {
      companyId: user.company_id,
      type: decision === 'approved'
        ? 'custody_request_approved' : 'custody_request_rejected',
      title: decision === 'approved' ? 'تم اعتماد طلب عهدتك' : 'تم رفض طلب عهدتك',
      body: decision === 'approved'
        ? `وافق المدير المالي على طلب عهدتك ${amountText(user.company_id, cr.amount)} — ${cr.description}، وسيحوّل لك العهدة (قد يكون المبلغ المحوّل مختلفاً عن المطلوب) وتُضاف إلى رصيدك عند إضافتها فعلياً. رصيدك الحالي ${amountText(user.company_id, balance)} لم يتغير بالموافقة${note ? `، ملاحظة: ${note}` : ''}`
        : `رفض المدير المالي طلب عهدتك ${amountText(user.company_id, cr.amount)} — ${cr.description}${note ? `، السبب: ${note}` : ''}، ولم يتغير رصيدك`,
      movementId: null,
      custodyRequestId: cr.id, employeeId: cr.employee_id,
    });
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  const totals = employeeTotals(cr.employee_id);
  return {
    custodyRequest: getCustodyRequest(cr.id),
    movement: null,
    balance: totals.balance, totals,
    employee: employee ? employeeSummary(employee) : null,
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
    // Reactivating counts against the plan's employee limit again.
    if (active && !employee.active) requireEmployeeSlot(user.company_id);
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
  const threshold = effectiveThreshold(user);
  const unread = db.prepare(
    'SELECT COUNT(*) AS n FROM notifications WHERE recipient_user_id = ? AND read_at IS NULL')
    .get(user.id).n;
  return {
    user: publicUser(user), company: publicCompany(company),
    balance: totals.balance, totals,
    movements: movementsQuery('m.employee_id = ?', [user.id]),
    projects,
    settlements: settlementsFor('employee_id = ?', [user.id]),
    custodyRequests: custodyRequestsQuery('cr.employee_id = ?', [user.id]),
    pendingCustodyRequestCount:
      pendingCustodyRequestCountFor('employee_id = ?', [user.id]),
    currentPeriod: currentPeriod(user.id),
    // Employees never receive subscription alerts; the manager sees them
    // on the dashboard. Their own custody alerts still show.
    alerts: employeeAlerts(user, threshold),
    settings: {
      lowBalanceThreshold: user.low_balance_threshold != null
        ? round2(user.low_balance_threshold) : null,
      companyLowBalanceThreshold: company.low_balance_threshold != null
        ? round2(company.low_balance_threshold) : null,
      effectiveLowBalanceThreshold: threshold,
    },
    unreadNotifications: unread,
  };
});

// POST /api/employee/custody-requests { amount, description }
// Creates a PENDING request only — no movement, no balance change — and
// notifies the company's managers. Blocked while the company is
// read-only (generic message for employees, no subscription details).
route('POST', '/api/employee/custody-requests', ({ body, user }) => {
  requireEmployee(user);
  requireWritableSubscription(user.company_id, user);
  const amount = validAmount(body.amount);
  const description = reqString(body, 'description', 'وصف طلب العهدة', { max: 500 });
  let requestId;
  db.exec('BEGIN');
  try {
    const info = db.prepare(`
      INSERT INTO custody_requests (company_id, employee_id, amount, description, created_at)
      VALUES (?,?,?,?,?)`)
      .run(user.company_id, user.id, amount, description, nowIso());
    requestId = Number(info.lastInsertRowid);
    notifyManagers(user.company_id, {
      type: 'custody_request_created', title: 'طلب عهدة جديد',
      body: `طلب ${user.name} عهدة ${amountText(user.company_id, amount)} — ${description} بانتظار قرارك`,
      custodyRequestId: requestId, employeeId: user.id,
    });
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return {
    status: 201,
    data: {
      custodyRequest: getCustodyRequest(requestId),
      balance: employeeBalance(user.id),
    },
  };
});

// GET /api/employee/custody-requests?status=pending|approved|rejected|all
// (default all — the employee's own request history, newest first)
route('GET', '/api/employee/custody-requests', ({ query, user }) => {
  requireEmployee(user);
  const status = (query.get('status') || 'all').toLowerCase();
  if (!['pending', 'approved', 'rejected', 'all'].includes(status)) {
    throw bad('حالة طلب العهدة يجب أن تكون pending أو approved أو rejected أو all');
  }
  let limit = Number(query.get('limit') || 200);
  if (!Number.isInteger(limit) || limit < 1) limit = 200;
  limit = Math.min(limit, 1000);
  const clauses = ['cr.employee_id = ?'];
  const params = [user.id];
  if (status !== 'all') { clauses.push('cr.status = ?'); params.push(status); }
  const where = clauses.join(' AND ');
  const custodyRequests = custodyRequestsQuery(where, params, limit);
  const countRow = db.prepare(
    `SELECT COUNT(*) AS n FROM custody_requests cr WHERE ${where}`).get(...params);
  return {
    custodyRequests, count: countRow.n, status, limit,
    pendingCustodyRequestCount:
      pendingCustodyRequestCountFor('employee_id = ?', [user.id]),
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
  requireWritableSubscription(user.company_id, user);
  const amount = validAmount(body.amount);
  const split = body.type === 'expense'
    ? validPaymentSplit(body, amount)
    : { paymentSource: 'custody', custodyAmount: amount, personalAmount: 0 };
  const supplier = optString(body, 'supplier');
  const invoiceNumber = optString(body, 'invoiceNumber', { max: 100 });
  const description = optString(body, 'description');
  // Duplicate / unusual-amount warnings never block saving. A new expense
  // is saved as 'pending' manager approval and deducted from the balance
  // immediately; approval later changes nothing, rejection returns it.
  const warnings = body.type === 'expense'
    ? expenseWarnings(user.id, { amount, supplier, invoiceNumber }) : [];
  let movement;
  db.exec('BEGIN');
  try {
    movement = insertMovement({
      companyId: user.company_id, employeeId: user.id, type: body.type,
      amount, ...split,
      description,
      project: optString(body, 'project'),
      supplier,
      paymentMethod: optString(body, 'paymentMethod', { max: 100 }),
      invoiceNumber,
      attachmentData: validAttachment(body.attachmentDataUrl),
      approvalStatus: body.type === 'expense' ? 'pending' : 'approved',
      createdBy: user.id,
    });
    notifyManagers(user.company_id, {
      type: body.type === 'expense' ? 'expense_approval_requested' : 'return_created',
      title: body.type === 'expense' ? 'طلب اعتماد مصروف' : 'إرجاع عهدة',
      body: body.type === 'expense'
        ? `سجّل ${user.name} مصروفاً ${amountText(user.company_id, amount)}${supplier ? ` لدى ${supplier}` : ''}${description ? ` — ${description}` : ''} بانتظار اعتمادك (خُصم من رصيده مؤقتاً)`
        : `أرجع ${user.name} مبلغ ${amountText(user.company_id, amount)} من العهدة${description ? ` — ${description}` : ''}`,
      movementId: movement.id, employeeId: user.id,
    });
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return {
    status: 201,
    data: {
      movement: publicMovement(movement), balance: employeeBalance(user.id),
      totals: employeeTotals(user.id), warnings,
    },
  };
});

// ---- notifications (own inbox only, both roles)
route('GET', '/api/notifications', ({ query, user }) => {
  let limit = Number(query.get('limit') || 100);
  if (!Number.isInteger(limit) || limit < 1) limit = 100;
  limit = Math.min(limit, 500);
  const unreadOnly = ['1', 'true'].includes(String(query.get('unreadOnly') || '').toLowerCase());
  const rows = db.prepare(`
    SELECT * FROM notifications WHERE recipient_user_id = ?
    ${unreadOnly ? 'AND read_at IS NULL' : ''}
    ORDER BY created_at DESC, id DESC LIMIT ?`).all(user.id, limit);
  const unreadCount = db.prepare(
    'SELECT COUNT(*) AS n FROM notifications WHERE recipient_user_id = ? AND read_at IS NULL')
    .get(user.id).n;
  return { notifications: rows.map(publicNotification), unreadCount };
});

route('POST', '/api/notifications/read-all', ({ user }) => {
  const info = db.prepare(
    'UPDATE notifications SET read_at = ? WHERE recipient_user_id = ? AND read_at IS NULL')
    .run(nowIso(), user.id);
  return { ok: true, updated: Number(info.changes), unreadCount: 0 };
});

route('POST', '/api/notifications/:id/read', ({ params, user }) => {
  const row = db.prepare(
    'SELECT * FROM notifications WHERE id = ? AND recipient_user_id = ?')
    .get(Number(params.id), user.id);
  if (!row) throw notFound('الإشعار غير موجود');
  if (!row.read_at) {
    db.prepare('UPDATE notifications SET read_at = ? WHERE id = ?').run(nowIso(), row.id);
    row.read_at = nowIso();
  }
  const unreadCount = db.prepare(
    'SELECT COUNT(*) AS n FROM notifications WHERE recipient_user_id = ? AND read_at IS NULL')
    .get(user.id).n;
  return { ok: true, notification: publicNotification(row), unreadCount };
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
  requireWritableSubscription(user.company_id, user);
  // Legacy: custody movements created by pre-2026-12-18.6 request approvals
  // are those requests' audit records; deleting one would silently undo an
  // approved request. New approvals create no movement.
  const linkedRequest = db.prepare(
    'SELECT id FROM custody_requests WHERE created_movement_id = ?').get(m.id);
  if (linkedRequest) {
    throw new ApiError(409,
      'هذه العهدة ناتجة عن طلب عهدة معتمد ولا يمكن حذفها',
      'custody_request_movement_locked');
  }
  if (m.type === 'expense' && (m.approval_status || 'approved') === 'pending') {
    throw new ApiError(409,
      'هذا المصروف بانتظار اعتماد المدير المالي ولا يمكن حذفه — القرار للمدير',
      'movement_pending_approval');
  }
  if (m.type === 'expense' && m.approval_status === 'rejected') {
    throw new ApiError(409,
      'المصروف المرفوض يبقى ظاهراً في السجل ولا يمكن حذفه',
      'movement_rejected');
  }
  // A movement inside a settled (closed) period is part of that period's
  // snapshot report; deleting it would falsify the settlement.
  const settled = db.prepare(
    'SELECT MAX(to_movement_id) AS cutoff FROM settlements WHERE employee_id = ?')
    .get(m.employee_id);
  if (settled.cutoff && m.id <= settled.cutoff) {
    throw new ApiError(409,
      'هذه الحركة ضمن فترة عهدة مقفلة بالتسوية ولا يمكن حذفها', 'movement_settled');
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
  // format: omitted/'standard' = the original report; 'accounting' adds
  // double-entry debit/credit rows (same movements, same scoping).
  const format = (query.get('format') || 'standard').toLowerCase();
  if (!['standard', 'accounting'].includes(format)) {
    throw bad('صيغة التقرير يجب أن تكون standard أو accounting');
  }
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
  const range = dateRangeClauses(query, 'm.');
  clauses.push(...range.clauses); params.push(...range.params);
  const totalRange = dateRangeClauses(query, '');
  totalClauses.push(...totalRange.clauses); totalParams.push(...totalRange.params);
  // An employee's report is always scoped to their own movements only.
  const subjectId = user.role === 'employee' ? user.id
    : (query.get('employeeId') ? Number(query.get('employeeId')) : null);
  const overall = subjectId ? employeeTotals(subjectId) : null;
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id);
  // Report data carries NO invoice images and NO category: movements keep
  // only hasAttachment (a boolean) plus approval status; the invoice photo
  // itself is fetched separately via GET /api/movements/:id/attachment.
  // Profile photos are stripped from report rows too, keeping it light.
  const movements = movementsQuery(clauses.join(' AND '), params, 5000)
    .map(({ employeeAvatarDataUrl, ...rest }) => rest);
  // Settlements in scope: the subject employee's, or the whole company's
  // for a company-scope manager report; from/to filter on settled_at.
  const settleClauses = ['company_id = ?'];
  const settleParams = [user.company_id];
  if (subjectId) { settleClauses.push('employee_id = ?'); settleParams.push(subjectId); }
  if (range.clauses.length) {
    for (let i = 0; i < range.clauses.length; i++) {
      settleClauses.push(range.clauses[i].replace('m.created_at', 'settled_at'));
      settleParams.push(range.params[i]);
    }
  }
  return {
    format,
    scope: user.role === 'employee' ? 'own' : (subjectId ? 'employee' : 'company'),
    currency: companyCurrency(user.company_id),
    company: publicCompany(company, { manager: user.role === 'manager' }),
    employee: subjectId ? (() => {
      const e = db.prepare('SELECT * FROM users WHERE id = ?').get(subjectId);
      if (!e) return null;
      const summary = employeeSummary(e);
      return {
        id: e.id, name: e.name, email: e.email, department: e.department,
        balance: summary.balance,
        custodyTotal: summary.custodyTotal, expenseTotal: summary.expenseTotal,
        returnTotal: summary.returnTotal, personalDue: summary.personalDue,
        pendingExpenseTotal: summary.pendingExpenseTotal,
        pendingApprovalCount: summary.pendingApprovalCount,
        rejectedExpenseTotal: summary.rejectedExpenseTotal,
        lastMovementAt: summary.lastMovementAt,
      };
    })() : null,
    movements,
    totals: totalsFor(totalClauses.join(' AND '), totalParams),
    // Remaining custody balance overall (not just the report period).
    balance: overall ? overall.balance : totalsFor('company_id = ?', [user.company_id]).balance,
    overallTotals: overall,
    settlements: settlementsFor(settleClauses.join(' AND '), settleParams),
    currentPeriod: subjectId ? currentPeriod(subjectId) : null,
    ...(format === 'accounting'
      ? { accounting: { currency: companyCurrency(user.company_id), ...accountingEntries(movements) } }
      : {}),
  };
});

// ---- program owner (OHDA_OWNER_EMAIL): companies, plans, limits.
// No payment gateway exists; the owner activates a plan manually after
// payment outside the system. No secrets are exposed here: no password
// hashes, no tokens, no tax/CR numbers, no movement data.
function requireOwner(user) {
  if (!isOwner(user)) throw forbidden('هذه العملية لمالك البرنامج فقط');
}
function ownerCompanyRow(c) {
  const managers = db.prepare(
    "SELECT id, name, email FROM users WHERE company_id = ? AND role = 'manager' ORDER BY id")
    .all(c.id);
  return {
    id: c.id, name: c.name, currency: c.currency || 'SAR', createdAt: c.created_at,
    managers, employeeCount: activeEmployeeCount(c.id),
    subscription: subscriptionInfo(c.id),
  };
}

route('GET', '/api/owner/companies', ({ user }) => {
  requireOwner(user);
  const companies = db.prepare('SELECT * FROM companies ORDER BY id').all();
  return {
    companies: companies.map(ownerCompanyRow),
    plans: Object.entries(PLAN_EMPLOYEE_LIMITS).map(([plan, employeeLimit]) => ({
      plan, planLabel: PLAN_LABELS[plan], employeeLimit,
    })),
  };
});

// PATCH { plan?, status?, employeeLimit?, currentPeriodEnd? }
// - employeeLimit: positive integer override, or null to clear the
//   override and fall back to the plan limit (enterprise = unlimited).
// - Activating a paid plan (plan != trial) without an explicit status
//   sets status 'active'; returning to trial sets 'trialing'. If the
//   resulting period already ended and no currentPeriodEnd is given, a
//   fresh period starts now (30 days paid / 14 days trial) so activation
//   actually restores full access.
route('PATCH', '/api/owner/companies/:id', ({ body, params, user }) => {
  requireOwner(user);
  const company = db.prepare('SELECT * FROM companies WHERE id = ?').get(Number(params.id));
  if (!company) throw notFound('الشركة غير موجودة');
  const sub = db.prepare('SELECT * FROM subscriptions WHERE company_id = ?').get(company.id);
  let plan = sub.plan;
  let status = sub.status;
  let employeeLimit = sub.employee_limit;
  let periodEnd = sub.current_period_end;
  if (body.plan !== undefined) {
    if (!Object.prototype.hasOwnProperty.call(PLAN_EMPLOYEE_LIMITS, body.plan)) {
      throw bad(`الباقة يجب أن تكون واحدة من: ${Object.keys(PLAN_EMPLOYEE_LIMITS).join('، ')}`);
    }
    plan = body.plan;
    if (body.status === undefined) status = plan === 'trial' ? 'trialing' : 'active';
  }
  if (body.status !== undefined) {
    if (!SUBSCRIPTION_STATUSES.includes(body.status)) {
      throw bad(`الحالة يجب أن تكون واحدة من: ${SUBSCRIPTION_STATUSES.join('، ')}`);
    }
    status = body.status;
  }
  if (body.employeeLimit !== undefined) {
    if (body.employeeLimit === null) {
      employeeLimit = null;
    } else if (Number.isInteger(body.employeeLimit) && body.employeeLimit >= 0 &&
               body.employeeLimit <= 100000) {
      employeeLimit = body.employeeLimit;
    } else {
      throw bad('حد الموظفين يجب أن يكون عدداً صحيحاً لا يقل عن صفر، أو null لحد الباقة');
    }
  }
  if (body.currentPeriodEnd !== undefined) {
    if (Number.isNaN(Date.parse(body.currentPeriodEnd))) {
      throw bad('تاريخ انتهاء الفترة غير صحيح');
    }
    periodEnd = new Date(body.currentPeriodEnd).toISOString();
  } else if ((status === 'active' || status === 'trialing') &&
             Date.parse(periodEnd) <= Date.now() &&
             (body.plan !== undefined || body.status !== undefined)) {
    const days = plan === 'trial' ? TRIAL_DAYS : 30;
    periodEnd = new Date(Date.now() + days * 86400e3).toISOString();
  }
  db.prepare(
    `UPDATE subscriptions SET plan = ?, status = ?, employee_limit = ?,
       current_period_end = ? WHERE company_id = ?`)
    .run(plan, status, employeeLimit, periodEnd, company.id);
  const fresh = db.prepare('SELECT * FROM companies WHERE id = ?').get(company.id);
  return { company: ownerCompanyRow(fresh) };
});

// ---------------------------------------------------------------- server
const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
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
    const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
    const ctx = { body, params, query: url.searchParams, user: null, session: null, ip };
    if (matched.auth) Object.assign(ctx, authenticate(req));
    const result = await matched.handler(ctx);
    if (result && typeof result === 'object' && 'status' in result && 'data' in result) {
      return sendJson(res, result.status, result.data);
    }
    return sendJson(res, 200, result ?? { ok: true });
  } catch (err) {
    if (err instanceof ApiError) {
      return sendJson(res, err.status,
        { error: err.message, ...(err.code ? { code: err.code } : {}) });
    }
    console.error(err);
    return sendJson(res, 500, { error: 'حدث خطأ في الخادم، حاول مرة أخرى' });
  }
});

server.listen(PORT, () => {
  console.log(`Ohda backend listening on port ${server.address().port} (db: ${DB_PATH})`);
});

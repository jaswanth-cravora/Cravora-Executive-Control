import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import session from "express-session";
import SQLiteStoreFactory from "connect-sqlite3";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import twilio from "twilio";
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  generateRegistrationOptions,
  verifyRegistrationResponse
} from "@simplewebauthn/server";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const FRONTEND_ORIGIN = (process.env.FRONTEND_ORIGIN || "https://admin.cravora.co.in").replace(/\/$/, "");
const RP_ID = process.env.RP_ID || "cravora.co.in";
const RP_NAME = "CRAVORA Executive Control";
const ORIGIN = (process.env.WEBAUTHN_ORIGIN || FRONTEND_ORIGIN).replace(/\/$/, "");
const DB_PATH = process.env.DB_PATH || "./data/cravora-auth.sqlite";
const COOKIE_NAME = "cravora.exec.sid";
const PRE_AUTH_MS = 10 * 60 * 1000;
const AUTHENTICATED_MS = 30 * 60 * 1000;

for (const name of ["SESSION_SECRET", "OTP_PEPPER", "FOUNDER_PASSWORD_HASH",
  "FOUNDER_PHONE", "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM_NUMBER"]) {
  if (!process.env[name]) throw new Error(`Missing required environment variable: ${name}`);
}
if (process.env.SESSION_SECRET.length < 32 || process.env.OTP_PEPPER.length < 32) {
  throw new Error("SESSION_SECRET and OTP_PEPPER must each be at least 32 characters.");
}
if (!/^\$2[aby]\$/.test(process.env.FOUNDER_PASSWORD_HASH)) {
  throw new Error("FOUNDER_PASSWORD_HASH must contain a bcrypt hash, not a plaintext password.");
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
fs.mkdirSync("./data", { recursive: true });

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS executives (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('founder','cofounder')),
    email TEXT NOT NULL UNIQUE,
    phone TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS webauthn_credentials (
    credential_id TEXT PRIMARY KEY,
    executive_id TEXT NOT NULL REFERENCES executives(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL,
    counter INTEGER NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS auth_rate_limits (
    rate_key TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    attempts INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS auth_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    executive_id TEXT,
    event TEXT NOT NULL,
    ip_address TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

// Founder-only bootstrap. The schema already supports adding a co-founder account later.
db.prepare(`
  INSERT INTO executives (id, role, email, phone, password_hash, active)
  VALUES ('cravora-founder', 'founder', 'founder@cravora.co.in', ?, ?, 1)
  ON CONFLICT(id) DO UPDATE SET
    phone = excluded.phone,
    password_hash = excluded.password_hash,
    active = 1
`).run(process.env.FOUNDER_PHONE, process.env.FOUNDER_PASSWORD_HASH);

const founder = db.prepare("SELECT * FROM executives WHERE id = ?").get("cravora-founder");
const twilioClient = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
const SQLiteStore = SQLiteStoreFactory(session);

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({
  origin(origin, callback) {
    if (!origin || origin === FRONTEND_ORIGIN) return callback(null, true);
    return callback(new Error("Origin not allowed by CRAVORA Admin API."));
  },
  credentials: true,
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "X-Enrollment-Secret"]
}));
app.use(express.json({ limit: "32kb", strict: true }));

// Reject cross-origin state-changing requests. Admin UI and API must use HTTPS.
app.use("/api", (req, res, next) => {
  if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method) &&
      req.get("origin") !== FRONTEND_ORIGIN) {
    return res.status(403).json({ message: "Request origin not allowed." });
  }
  next();
});

app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: "./data" }),
  name: COOKIE_NAME,
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    domain: process.env.COOKIE_DOMAIN || undefined,
    path: "/",
    maxAge: PRE_AUTH_MS
  }
}));

const shaOtp = value => crypto.createHmac("sha256", process.env.OTP_PEPPER).update(value).digest("hex");
const safeEqual = (a, b) => {
  const left = Buffer.from(String(a || ""), "hex");
  const right = Buffer.from(String(b || ""), "hex");
  return left.length === right.length && left.length > 0 && crypto.timingSafeEqual(left, right);
};
const ipOf = req => String(req.ip || req.socket.remoteAddress || "unknown").slice(0, 80);
const audit = (req, event, executiveId = null) => {
  db.prepare("INSERT INTO auth_audit (executive_id,event,ip_address) VALUES (?,?,?)")
    .run(executiveId, event, ipOf(req));
};

function rateLimit(key, maxAttempts, windowMs) {
  const now = Date.now();
  const tx = db.transaction(() => {
    const row = db.prepare("SELECT * FROM auth_rate_limits WHERE rate_key=?").get(key);
    if (!row || now - row.window_start >= windowMs) {
      db.prepare(`
        INSERT INTO auth_rate_limits (rate_key,window_start,attempts) VALUES (?,?,1)
        ON CONFLICT(rate_key) DO UPDATE SET window_start=excluded.window_start, attempts=1
      `).run(key, now);
      return { allowed: true, remaining: maxAttempts - 1 };
    }
    if (row.attempts >= maxAttempts) return { allowed: false, remaining: 0 };
    db.prepare("UPDATE auth_rate_limits SET attempts=attempts+1 WHERE rate_key=?").run(key);
    return { allowed: true, remaining: maxAttempts - row.attempts - 1 };
  });
  return tx();
}

const requirePassword = (req, res, next) =>
  req.session.passwordVerified && req.session.executiveId === founder.id
    ? next() : res.status(401).json({ message: "Complete password verification first." });

const requireOtp = (req, res, next) =>
  req.session.otpVerified && req.session.executiveId === founder.id
    ? next() : res.status(401).json({ message: "Complete SMS verification first." });

const requireExecutive = (req, res, next) => {
  if (!req.session.executiveVerified || req.session.executiveId !== founder.id ||
      req.session.role !== "founder") {
    return res.status(401).json({ message: "Executive authentication is required." });
  }
  next();
};

function regenerateSession(req) {
  return new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
}
function saveSession(req) {
  return new Promise((resolve, reject) => req.session.save(err => err ? reject(err) : resolve()));
}

app.get("/api/health", (_req, res) => res.json({ ok: true, service: "CRAVORA Executive Control" }));

// Stage 1: Founder password.
app.post("/api/auth/password", async (req, res, next) => {
  try {
    const limit = rateLimit(`password:${ipOf(req)}`, 10, 15 * 60 * 1000);
    if (!limit.allowed) return res.status(429).json({ message: "Too many attempts. Try again later." });

    const password = String(req.body?.password || "");
    if (!password || password.length > 256) {
      return res.status(400).json({ message: "Enter your password." });
    }
    const account = db.prepare("SELECT * FROM executives WHERE id=? AND active=1").get("cravora-founder");
    const ok = await bcrypt.compare(password, account.password_hash);
    if (!ok) {
      audit(req, "password_failed", account.id);
      return res.status(401).json({ message: "Incorrect password." });
    }

    await regenerateSession(req);
    req.session.executiveId = account.id;
    req.session.role = account.role;
    req.session.passwordVerified = true;
    req.session.otpVerified = false;
    req.session.executiveVerified = false;
    req.session.cookie.maxAge = PRE_AUTH_MS;
    await saveSession(req);
    audit(req, "password_verified", account.id);
    res.json({ ok: true, next: "otp" });
  } catch (error) { next(error); }
});

// Stage 2a: Send SMS OTP.
app.post("/api/auth/otp/request", requirePassword, async (req, res, next) => {
  try {
    const limit = rateLimit(`otp-send:${founder.id}:${ipOf(req)}`, 3, 10 * 60 * 1000);
    if (!limit.allowed) return res.status(429).json({ message: "OTP request limit reached. Try again later." });
    if (req.session.lastOtpSentAt && Date.now() - req.session.lastOtpSentAt < 60 * 1000) {
      return res.status(429).json({ message: "Please wait 60 seconds before requesting another OTP." });
    }

    const otp = String(crypto.randomInt(100000, 1000000));
    req.session.otpHash = shaOtp(otp);
    req.session.otpExpiresAt = Date.now() + 5 * 60 * 1000;
    req.session.otpAttempts = 0;
    req.session.otpVerified = false;
    req.session.lastOtpSentAt = Date.now();

    try {
      await twilioClient.messages.create({
        body: `Your CRAVORA Executive Control verification code is ${otp}. It expires in 5 minutes. Do not share it.`,
        from: process.env.TWILIO_FROM_NUMBER,
        to: founder.phone
      });
    } catch (smsError) {
      req.session.otpHash = null;
      req.session.otpExpiresAt = null;
      await saveSession(req);
      console.error("SMS provider error:", smsError.message);
      return res.status(502).json({ message: "Could not send SMS OTP. Check the SMS provider configuration." });
    }

    await saveSession(req);
    audit(req, "otp_sent", founder.id);
    res.json({ ok: true, message: "OTP sent. It expires in 5 minutes." });
  } catch (error) { next(error); }
});

// Stage 2b: Verify SMS OTP.
app.post("/api/auth/otp/verify", requirePassword, async (req, res, next) => {
  try {
    const limit = rateLimit(`otp-verify:${founder.id}:${ipOf(req)}`, 10, 10 * 60 * 1000);
    if (!limit.allowed) return res.status(429).json({ message: "Too many OTP attempts. Try again later." });

    const otp = String(req.body?.otp || "");
    if (!req.session.otpHash || Date.now() > Number(req.session.otpExpiresAt || 0)) {
      return res.status(400).json({ message: "OTP expired. Request a new code." });
    }
    req.session.otpAttempts = Number(req.session.otpAttempts || 0) + 1;
    if (req.session.otpAttempts > 5) {
      req.session.otpHash = null;
      req.session.otpExpiresAt = null;
      await saveSession(req);
      return res.status(429).json({ message: "Too many attempts. Request a new OTP." });
    }
    if (!/^\d{6}$/.test(otp) || !safeEqual(shaOtp(otp), req.session.otpHash)) {
      await saveSession(req);
      audit(req, "otp_failed", founder.id);
      return res.status(401).json({ message: "Incorrect OTP." });
    }

    req.session.otpVerified = true;
    req.session.otpHash = null;
    req.session.otpExpiresAt = null;
    await saveSession(req);
    audit(req, "otp_verified", founder.id);
    res.json({ ok: true, next: "passkey" });
  } catch (error) { next(error); }
});

// One-time founder passkey enrollment. Disable by removing ENROLLMENT_SECRET after enrollment.
function checkEnrollmentSecret(req, res) {
  const expected = process.env.ENROLLMENT_SECRET || "";
  const supplied = req.get("x-enrollment-secret") || "";
  if (!expected || !supplied ||
      !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(supplied.padEnd(expected.length).slice(0, expected.length))) ||
      supplied.length !== expected.length) {
    res.status(403).json({ message: "Device enrollment is disabled or the enrollment secret is invalid." });
    return false;
  }
  const alreadyEnrolled = db.prepare("SELECT 1 FROM webauthn_credentials WHERE executive_id=? LIMIT 1").get(founder.id);
  if (alreadyEnrolled) {
    res.status(409).json({ message: "A founder passkey is already enrolled. Contact the system administrator for recovery." });
    return false;
  }
  return true;
}

app.post("/api/webauthn/registration/options", requireOtp, async (req, res, next) => {
  try {
    if (!checkEnrollmentSecret(req, res)) return;
    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userID: new TextEncoder().encode(founder.id),
      userName: founder.email,
      userDisplayName: "CRAVORA Founder",
      attestationType: "none",
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required"
      },
      excludeCredentials: db.prepare("SELECT credential_id,transports FROM webauthn_credentials WHERE executive_id=?")
        .all(founder.id).map(c => ({ id: c.credential_id, transports: JSON.parse(c.transports) }))
    });
    req.session.registrationChallenge = options.challenge;
    await saveSession(req);
    res.json(options);
  } catch (error) { next(error); }
});

app.post("/api/webauthn/registration/verify", requireOtp, async (req, res, next) => {
  try {
    if (!checkEnrollmentSecret(req, res)) return;
    if (!req.session.registrationChallenge) return res.status(400).json({ message: "Registration challenge missing. Start enrollment again." });

    const verification = await verifyRegistrationResponse({
      response: req.body?.response,
      expectedChallenge: req.session.registrationChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true
    });
    req.session.registrationChallenge = null;

    if (!verification.verified || !verification.registrationInfo) {
      await saveSession(req);
      return res.status(400).json({ message: "Could not verify device registration." });
    }
    const credential = verification.registrationInfo.credential;
    db.prepare(`
      INSERT INTO webauthn_credentials (credential_id,executive_id,public_key,counter,transports)
      VALUES (?,?,?,?,?)
    `).run(
      credential.id,
      founder.id,
      Buffer.from(credential.publicKey),
      credential.counter,
      JSON.stringify(credential.transports || [])
    );
    await saveSession(req);
    audit(req, "passkey_enrolled", founder.id);
    res.json({ ok: true, message: "Founder passkey enrolled. Remove ENROLLMENT_SECRET from the server environment now." });
  } catch (error) { next(error); }
});

// Stage 3: Generate and verify the founder's enrolled passkey.
app.post("/api/webauthn/authentication/options", requireOtp, async (req, res, next) => {
  try {
    const list = db.prepare("SELECT credential_id,transports FROM webauthn_credentials WHERE executive_id=?")
      .all(founder.id);
    if (!list.length) {
      return res.status(409).json({ message: "No founder passkey is enrolled. Complete one-time device enrollment first." });
    }
    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: list.map(c => ({ id: c.credential_id, transports: JSON.parse(c.transports) })),
      userVerification: "required"
    });
    req.session.authenticationChallenge = options.challenge;
    await saveSession(req);
    res.json(options);
  } catch (error) { next(error); }
});

app.post("/api/webauthn/authentication/verify", requireOtp, async (req, res, next) => {
  try {
    const response = req.body?.response;
    if (!req.session.authenticationChallenge) {
      return res.status(400).json({ message: "Authentication challenge missing. Start device verification again." });
    }
    const stored = db.prepare(`
      SELECT * FROM webauthn_credentials WHERE credential_id=? AND executive_id=?
    `).get(response?.id, founder.id);
    if (!stored) return res.status(401).json({ message: "This device is not enrolled for the founder account." });

    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: req.session.authenticationChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true,
      credential: {
        id: stored.credential_id,
        publicKey: new Uint8Array(stored.public_key),
        counter: stored.counter,
        transports: JSON.parse(stored.transports)
      }
    });
    req.session.authenticationChallenge = null;

    if (!verification.verified) {
      await saveSession(req);
      audit(req, "passkey_failed", founder.id);
      return res.status(401).json({ message: "Device verification failed." });
    }

    db.prepare("UPDATE webauthn_credentials SET counter=? WHERE credential_id=?")
      .run(verification.authenticationInfo.newCounter, stored.credential_id);

    // Rotate the session ID after all factors pass to prevent session fixation.
    const executiveId = founder.id;
    await regenerateSession(req);
    req.session.executiveId = executiveId;
    req.session.role = "founder";
    req.session.passwordVerified = true;
    req.session.otpVerified = true;
    req.session.executiveVerified = true;
    req.session.authenticatedAt = Date.now();
    req.session.cookie.maxAge = AUTHENTICATED_MS;
    await saveSession(req);
    audit(req, "login_success", founder.id);
    res.json({ ok: true, next: "dashboard" });
  } catch (error) { next(error); }
});

// The frontend must call this before displaying the dashboard.
app.get("/api/auth/me", requireExecutive, (req, res) => {
  res.json({
    authenticated: true,
    executive: { id: founder.id, email: founder.email, role: "founder" },
    expiresInMs: req.session.cookie.maxAge
  });
});

app.post("/api/auth/logout", (req, res, next) => {
  const wasAuthenticated = Boolean(req.session?.executiveId);
  const executiveId = req.session?.executiveId || null;
  req.session.destroy(error => {
    if (error) return next(error);
    res.clearCookie(COOKIE_NAME, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      domain: process.env.COOKIE_DOMAIN || undefined,
      path: "/"
    });
    if (wasAuthenticated) audit(req, "logout", executiveId);
    res.json({ ok: true });
  });
});

// Example protected route: use this middleware for every executive-only API.
app.get("/api/admin/summary", requireExecutive, (_req, res) => {
  res.json({ ok: true, message: "Founder-authorized CRAVORA Admin API." });
});

app.use((err, _req, res, _next) => {
  console.error("CRAVORA API error:", err.message);
  if (res.headersSent) return;
  res.status(500).json({ message: "Internal server error." });
});

app.listen(PORT, () => {
  console.log(`CRAVORA Executive Auth API listening on port ${PORT}`);
});

import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import session from "express-session";
import SQLiteStoreFactory from "connect-sqlite3";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import twilio from "twilio";
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  generateRegistrationOptions,
  verifyRegistrationResponse
} from "@simplewebauthn/server";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "https://admin.cravora.co.in";
const RP_ID = process.env.RP_ID || "cravora.co.in";
const RP_NAME = "CRAVORA Executive Control";
const ORIGIN = process.env.WEBAUTHN_ORIGIN || FRONTEND_ORIGIN;

if (!process.env.SESSION_SECRET || !process.env.FOUNDER_PASSWORD_HASH) {
  throw new Error("Set SESSION_SECRET and FOUNDER_PASSWORD_HASH in backend/.env");
}
if (!process.env.FOUNDER_PHONE || !process.env.TWILIO_ACCOUNT_SID ||
    !process.env.TWILIO_AUTH_TOKEN || !process.env.TWILIO_FROM_NUMBER) {
  throw new Error("Set Twilio credentials and FOUNDER_PHONE in backend/.env");
}

const db = new Database(process.env.DB_PATH || "./cravora-auth.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
 CREATE TABLE IF NOT EXISTS credentials (
  credential_id TEXT PRIMARY KEY,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 );
`);
const SQLiteStore = SQLiteStoreFactory(session);
app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({ origin: FRONTEND_ORIGIN, credentials: true }));
app.use(express.json({ limit: "32kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: "./data" }),
  name: "cravora.exec.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true, secure: process.env.NODE_ENV === "production",
    sameSite: "lax", domain: process.env.COOKIE_DOMAIN || undefined,
    maxAge: 10 * 60 * 1000
  }
}));

const twilioClient = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
const credentials = () => db.prepare("SELECT * FROM credentials").all();
const requirePassword = (req,res,next) => req.session.passwordVerified ? next() : res.status(401).json({message:"Complete Verification 1 first."});
const requireOtp = (req,res,next) => req.session.otpVerified ? next() : res.status(401).json({message:"Complete Verification 2 first."});
const sha = value => crypto.createHash("sha256").update(value).digest("hex");

app.get("/api/health", (_req,res)=>res.json({ok:true,service:"CRAVORA Executive Control"}));

app.post("/api/auth/password", async (req,res) => {
 const password = String(req.body?.password || "");
 if (password.length < 1 || password.length > 256) return res.status(400).json({message:"Enter your password."});
 const ok = await bcrypt.compare(password, process.env.FOUNDER_PASSWORD_HASH);
 if (!ok) return res.status(401).json({message:"Incorrect password."});
 req.session.regenerate(err => {
  if (err) return res.status(500).json({message:"Could not start secure session."});
  req.session.passwordVerified = true;
  req.session.save(e => e ? res.status(500).json({message:"Could not save session."}) : res.json({ok:true}));
 });
});

app.post("/api/auth/otp/request", requirePassword, async (req,res) => {
 try {
  const otp = String(crypto.randomInt(100000,1000000));
  req.session.otpHash = sha(otp + process.env.OTP_PEPPER);
  req.session.otpExpires = Date.now() + 5 * 60 * 1000;
  req.session.otpAttempts = 0;
  await twilioClient.messages.create({
   body: `Your CRAVORA Executive Control verification code is ${otp}. It expires in 5 minutes. Do not share it.`,
   from: process.env.TWILIO_FROM_NUMBER,
   to: process.env.FOUNDER_PHONE
  });
  res.json({ok:true,message:"OTP sent to your registered mobile number. It expires in 5 minutes."});
 } catch (e) {
  console.error("SMS delivery error:", e.message);
  res.status(502).json({message:"Could not send SMS OTP. Check the SMS provider configuration."});
 }
});

app.post("/api/auth/otp/verify", requirePassword, (req,res) => {
 const otp=String(req.body?.otp||"");
 if (!req.session.otpHash || Date.now() > (req.session.otpExpires||0)) return res.status(400).json({message:"OTP expired. Request a new code."});
 req.session.otpAttempts=(req.session.otpAttempts||0)+1;
 if (req.session.otpAttempts>5) {
  req.session.otpHash=null;
  return res.status(429).json({message:"Too many attempts. Request a new OTP."});
 }
 const supplied=sha(otp + process.env.OTP_PEPPER);
 if (!/^\d{6}$/.test(otp) || supplied !== req.session.otpHash) return res.status(401).json({message:"Incorrect OTP."});
 req.session.otpVerified=true; req.session.otpHash=null; req.session.otpExpires=null;
 res.json({ok:true});
});

/* One-time credential enrollment. Protect with a private setup secret.
   Run this only for the founder's own device, then remove ENROLLMENT_SECRET. */
app.post("/api/webauthn/registration/options", requireOtp, async (req,res) => {
 if (!process.env.ENROLLMENT_SECRET || req.get("x-enrollment-secret") !== process.env.ENROLLMENT_SECRET)
  return res.status(403).json({message:"Device enrollment is disabled. Ask the system administrator."});
 const opts=await generateRegistrationOptions({
  rpName:RP_NAME, rpID:RP_ID, userID:new TextEncoder().encode("cravora-founder"),
  userName:"founder@cravora.co.in", userDisplayName:"CRAVORA Founder",
  attestationType:"none", authenticatorSelection:{
   residentKey:"preferred", userVerification:"required"
  },
  excludeCredentials:credentials().map(c=>({id:c.credential_id,transports:JSON.parse(c.transports)}))
 });
 req.session.registrationChallenge=opts.challenge;
 res.json(opts);
});

app.post("/api/webauthn/registration/verify", requireOtp, async (req,res) => {
 if (!process.env.ENROLLMENT_SECRET || req.get("x-enrollment-secret") !== process.env.ENROLLMENT_SECRET)
  return res.status(403).json({message:"Device enrollment is disabled."});
 try {
  const verification=await verifyRegistrationResponse({
   response:req.body.response, expectedChallenge:req.session.registrationChallenge,
   expectedOrigin:ORIGIN, expectedRPID:RP_ID, requireUserVerification:true
  });
  if (!verification.verified || !verification.registrationInfo) return res.status(400).json({message:"Could not verify device registration."});
  const info=verification.registrationInfo;
  const c=info.credential;
  db.prepare(`INSERT OR REPLACE INTO credentials (credential_id,public_key,counter,transports) VALUES (?,?,?,?)`)
   .run(c.id,Buffer.from(c.publicKey),c.counter,JSON.stringify(c.transports||[]));
  req.session.registrationChallenge=null;
  res.json({ok:true,message:"Founder device enrolled. Remove ENROLLMENT_SECRET from server settings now."});
 } catch(e) { console.error(e); res.status(400).json({message:"Device enrollment verification failed."}); }
});

app.post("/api/webauthn/authentication/options", requireOtp, async (req,res) => {
 const list=credentials();
 if (!list.length) return res.status(409).json({message:"No founder device is enrolled yet. Complete one-time device enrollment first."});
 const opts=await generateAuthenticationOptions({
  rpID:RP_ID, allowCredentials:list.map(c=>({id:c.credential_id,transports:JSON.parse(c.transports)})),
  userVerification:"required"
 });
 req.session.authenticationChallenge=opts.challenge;
 res.json(opts);
});

app.post("/api/webauthn/authentication/verify", requireOtp, async (req,res) => {
 try {
  const response=req.body?.response;
  const stored=db.prepare("SELECT * FROM credentials WHERE credential_id=?").get(response?.id);
  if (!stored) return res.status(401).json({message:"This device is not enrolled."});
  const verification=await verifyAuthenticationResponse({
   response, expectedChallenge:req.session.authenticationChallenge,
   expectedOrigin:ORIGIN, expectedRPID:RP_ID, requireUserVerification:true,
   credential:{
    id:stored.credential_id, publicKey:new Uint8Array(stored.public_key),
    counter:stored.counter, transports:JSON.parse(stored.transports)
   }
  });
  if (!verification.verified) return res.status(401).json({message:"Device verification failed."});
  db.prepare("UPDATE credentials SET counter=? WHERE credential_id=?")
   .run(verification.authenticationInfo.newCounter,stored.credential_id);
  req.session.authenticationChallenge=null;
  req.session.executiveVerified=true;
  res.json({ok:true});
 } catch(e) { console.error(e); res.status(400).json({message:"Device verification failed. Try again."}); }
});

app.post("/api/auth/logout",(req,res)=>req.session.destroy(()=>res.clearCookie("cravora.exec.sid").json({ok:true})));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({message:"Internal server error."});});
app.listen(PORT,()=>console.log(`CRAVORA auth API listening on ${PORT}`));

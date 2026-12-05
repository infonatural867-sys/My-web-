import { Hono } from "hono";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";

type Env = { APP_ENV: string; SUPABASE_URL?: string; SUPABASE_SERVICE_ROLE_KEY?: string; TURNSTILE_SECRET_KEY?: string };
const app = new Hono<{ Bindings: Env }>();
app.use("*", secureHeaders());
app.use("/api/*", cors({ origin: (origin) => origin && /^https:\/\/(.*\.)?safebondhu\.(pages\.dev|in|com)$/.test(origin) ? origin : "", allowMethods: ["GET","POST","OPTIONS"], allowHeaders: ["Content-Type","Authorization"], maxAge: 600 }));

const windows = new Map<string, { count: number; start: number }>();
app.use("/api/*", async (c, next) => {
  const ip = c.req.header("CF-Connecting-IP") || "unknown";
  const now = Date.now();
  const entry = windows.get(ip);
  if (!entry || now - entry.start > 60_000) windows.set(ip, { count: 1, start: now });
  else if (++entry.count > 30) return c.json({ error: "অনেক বেশি অনুরোধ হয়েছে। এক মিনিট পরে চেষ্টা করুন।" }, 429);
  await next();
});

app.get("/api/v1/health", c => c.json({ ok: true, service: "SafeBondhu API", environment: c.env.APP_ENV }));
app.get("/api/v1/alerts", c => c.json({ items: [], notice: "লাইভ সতর্কতার উৎস এখনও সংযুক্ত নয়।" }));
app.get("/api/v1/guides", c => c.json({ items: [] }));
app.post("/api/v1/scan/:type", async c => {
  const type = c.req.param("type");
  if (!["message","url","phone","upi"].includes(type)) return c.json({ error: "অজানা পরীক্ষা ধরন" }, 404);
  const body = await c.req.json<{ value?: unknown }>().catch(() => ({}));
  if (typeof body.value !== "string" || !body.value.trim() || body.value.length > 3000) return c.json({ error: "সঠিক ইনপুট দিন" }, 400);
  // Privacy by default: input is processed in memory and is not logged or persisted.
  const value = body.value.trim();
  const flags: string[] = [];
  if (type === "url") {
    try {
      const u = new URL(value);
      if (!["http:","https:"].includes(u.protocol)) flags.push("অপ্রত্যাশিত URL protocol");
      if (u.protocol !== "https:") flags.push("HTTPS ব্যবহার করা হচ্ছে না");
      if (u.username || u.password) flags.push("URL-এ credentials রয়েছে");
      if (u.hostname.includes("xn--")) flags.push("Punycode domain");
      if (/(login|verify|kyc|wallet|prize|claim)/i.test(u.hostname + u.pathname)) flags.push("সন্দেহজনক শব্দ রয়েছে");
    } catch { flags.push("সঠিক URL format নয়"); }
  } else if (type === "message") {
    if (/(urgent|immediately|এখনই|শেষ সুযোগ|account blocked)/i.test(value)) flags.push("জরুরি চাপ সৃষ্টির ভাষা");
    if (/(otp|password|পাসওয়ার্ড|pin|পিন|cvv)/i.test(value)) flags.push("গোপন তথ্য চাওয়া হচ্ছে");
    if (/(click|লিংক|verify|claim|পুরস্কার)/i.test(value)) flags.push("লিংকে ক্লিক বা দাবি করতে বলা হয়েছে");
  } else if (type === "phone") {
    const n = value.replace(/\D/g, "");
    if (n.length < 10 || n.length > 13) flags.push("নম্বরের দৈর্ঘ্য অস্বাভাবিক");
  } else if (!/^[\w.-]{2,256}@[\w.-]{2,64}$/.test(value)) flags.push("UPI ID format মেলেনি");
  const level = flags.length > 1 ? "high" : flags.length ? "suspicious" : "unknown";
  return c.json({ level, flags, message: "এটি প্রাথমিক heuristic পরীক্ষা; নিরাপদ হওয়ার নিশ্চয়তা নয়।" });
});
app.post("/api/v1/reports", c => c.json({ error: "রিপোর্ট জমা দেওয়ার moderation workflow এখনও configure করা হয়নি।" }, 503));
app.notFound(c => c.json({ error: "API endpoint পাওয়া যায়নি" }, 404));
app.onError((err, c) => { console.error("request_failed", err.name); return c.json({ error: "সার্ভারে সমস্যা হয়েছে" }, 500); });
export default app;
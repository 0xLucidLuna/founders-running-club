// submit-application: saves a Pitch Night application.
//
// The page uploads the deck PDF (if any) straight to the private `pitch-decks`
// bucket, then posts the answers here. This function checks the Cloudflare
// Turnstile "I'm not a robot" token, keeps only known fields, confirms the
// uploaded deck exists, and inserts the row with the project's secret key.
// The public (anon) role cannot insert into pitch_applications directly.
//
// Secrets (Supabase > Edge Functions > Secrets), each optional:
//   TURNSTILE_SECRET_KEY  - while unset the CAPTCHA check is skipped, so the form
//                           keeps working before the Cloudflare keys exist.
//   RESEND_API_KEY        - while unset no confirmation email is sent.
//   EMAIL_FROM            - sender, default "Katya at Founders Running Club <pitchnight@austinfoundersrc.com>".
// The confirmation email never blocks a submission: if it fails, the application is still saved.
// SUPABASE_URL and SUPABASE_SECRET_KEYS come from Supabase.
// Deployed with verify_jwt = false (the page sends only the publishable key).

import { createClient } from "npm:@supabase/supabase-js@2";

const ALLOWED_ORIGINS = [
  "https://www.austinfoundersrc.com",
  "https://austinfoundersrc.com",
  "http://127.0.0.1:8765",
  "http://localhost:8765",
];

const FIELDS = [
  "first_name", "last_name", "email", "phone", "linkedin", "role", "cofounders",
  "austin_based", "austin_connection", "work_authorization", "visa_type",
  "company", "website", "one_liner", "category", "stage", "monthly_revenue", "total_raised", "raising_now",
  "deck_mode", "deck_path", "deck_url", "problem", "solution", "traction", "supporting_links",
  "feedback_wanted", "biggest_question", "judge_conflicts", "wants_intros", "heard_from", "accessibility",
  "consents",
];
const REQUIRED = ["first_name", "last_name", "email", "phone", "linkedin", "role", "austin_based", "work_authorization",
  "company", "one_liner", "category", "stage", "monthly_revenue", "total_raised", "raising_now", "deck_mode",
  "biggest_question", "judge_conflicts"];
const CONSENTS = ["in_person", "format", "no_guarantee", "sharing_media"];
const DECK_PATH_RE = /^applications\/[A-Za-z0-9-]{8,64}\/[A-Za-z0-9._-]{1,90}\.pdf$/i;

function cors(origin: string | null): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": origin && ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0],
    "Access-Control-Allow-Headers": "apikey, content-type, x-client-info, authorization",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    Vary: "Origin",
  };
}

async function captchaOk(token: string, ip: string | null): Promise<boolean> {
  const secret = Deno.env.get("TURNSTILE_SECRET_KEY");
  if (!secret) return true; // not switched on yet
  if (!token) return false;
  const body = new FormData();
  body.append("secret", secret);
  body.append("response", token);
  if (ip) body.append("remoteip", ip);
  try {
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
    const out = await res.json();
    return out.success === true;
  } catch {
    return false;
  }
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));

function confirmationEmail(firstName: string, company: string) {
  const subject = "We got your Pitch Night application";
  const gevity = "https://www.livegevity.co/member-application";
  const run = "https://luma.com/kyucmljf";
  const text = `Hi ${firstName},

Thank you so much for applying to pitch ${company} at Austin Founder Pitch Night! Your application is in.

Here's what happens next:
- Applications close Friday, January 15 at 11:59 PM CT.
- Our judges review every application by Wednesday, January 20.
- On Thursday, January 21, we'll email you to let you know if you're pitching on January 27, with the run of show and a deadline for final slides.

Pitch Night is Wednesday, January 27 at Gevity in Austin: 3 minutes to pitch, then 3 minutes of feedback from the judges.

Want to meet more founders before January 27? Two easy ways:

Run with Founders Running Club this Saturday. Every Saturday morning, founders, operators and investors run or walk together by Lady Bird Lake, then grab coffee. Go at your own pace. It's the best way to meet the people who'll be in the room: ${run}

Consider joining Gevity, Austin's private members club for people building ambitious things. Members get focused workspace with call pods and meeting rooms, a full gym with sauna and cold plunge, and founder roundtables and socials with people who get what you're building. Apply to join, and the Gevity team will invite you for a free tour: ${gevity}

If anything changes or you have a question, just reply to this email.

Thank you and good luck!
Katya
Founders Running Club - Austin
`;
  const f = esc(firstName), c = esc(company);
  const html = `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1a1a1a;max-width:560px;">
<p>Hi ${f},</p>
<p>Thank you so much for applying to pitch <strong>${c}</strong> at Austin Founder Pitch Night! Your application is in.</p>
<p style="margin-bottom:6px;">Here's what happens next:</p>
<ul style="margin-top:0;padding-left:20px;">
<li>Applications close <strong>Friday, January 15</strong> at 11:59 PM CT.</li>
<li>Our judges review every application by <strong>Wednesday, January 20</strong>.</li>
<li>On <strong>Thursday, January 21</strong>, we'll email you to let you know if you're pitching on January 27, with the run of show and a deadline for final slides.</li>
</ul>
<p>Pitch Night is <strong>Wednesday, January 27</strong> at Gevity in Austin: 3 minutes to pitch, then 3 minutes of feedback from the judges.</p>
<div style="background:#f4f4f2;border-radius:10px;padding:18px 18px 20px;margin:20px 0;">
<p style="margin:0 0 14px;"><strong>Want to meet more founders before January 27?</strong></p>
<p style="margin:0 0 4px;"><strong>Run with Founders Running Club this Saturday</strong></p>
<p style="margin:0 0 12px;">Every Saturday morning, founders, operators and investors run or walk together by Lady Bird Lake, then grab coffee. Go at your own pace. It's the best way to meet the people who'll be in the room.</p>
<p style="margin:0 0 20px;"><a href="${run}" style="display:inline-block;background:#1a1a1a;color:#ffffff;text-decoration:none;padding:9px 16px;border-radius:999px;font-weight:600;">Run with FRC this Saturday</a></p>
<div style="border-top:1px solid #dcdcd8;margin:0 0 18px;"></div>
<p style="margin:0 0 4px;"><strong>Consider joining Gevity</strong></p>
<p style="margin:0 0 12px;">Gevity is Austin's private members club for people building ambitious things. Members get focused workspace with call pods and meeting rooms, a full gym with sauna and cold plunge, and founder roundtables and socials with people who get what you're building. Apply to join, and the Gevity team will invite you for a free tour.</p>
<p style="margin:0;"><a href="${gevity}" style="display:inline-block;background:#1a1a1a;color:#ffffff;text-decoration:none;padding:9px 16px;border-radius:999px;font-weight:600;">Apply to join Gevity</a></p>
</div>
<p>If anything changes or you have a question, just reply to this email.</p>
<p>Thank you and good luck!<br>Katya<br><span style="color:#666;">Founders Running Club - Austin</span></p>
</div>`;
  return { subject, text, html };
}

async function sendConfirmation(to: string, firstName: string, company: string) {
  const key = Deno.env.get("RESEND_API_KEY");
  if (!key) return; // not switched on yet
  const { subject, text, html } = confirmationEmail(firstName, company);
  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: Deno.env.get("EMAIL_FROM") || "Katya at Founders Running Club <pitchnight@austinfoundersrc.com>",
        to: [to],
        reply_to: "katya@austinfoundersrc.com",
        subject, text, html,
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) console.error("submit-application email", res.status, (await res.text()).slice(0, 300));
  } catch (e) {
    console.error("submit-application email", String(e));
  }
}

Deno.serve(async (req) => {
  const headers = { ...cors(req.headers.get("Origin")), "Content-Type": "application/json" };
  const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers });
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return reply(405, { error: "method_not_allowed" });

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return reply(400, { error: "bad_json" }); }
  const input = (body.application ?? {}) as Record<string, unknown>;

  const ip = req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for")?.split(",")[0].trim() || null;
  if (!(await captchaOk(String(body.captcha_token ?? ""), ip))) return reply(403, { error: "captcha_failed" });

  // Keep only known fields; trim text; empty strings become null.
  const row: Record<string, unknown> = {};
  for (const k of FIELDS) {
    const v = input[k];
    if (typeof v === "string") row[k] = v.trim() || null;
    else if (Array.isArray(v)) row[k] = v.filter((x) => typeof x === "string").slice(0, 10);
    else if (v && typeof v === "object" && k === "consents") row[k] = v;
  }
  const missing = REQUIRED.filter((k) => !row[k]);
  const consents = (row.consents ?? {}) as Record<string, unknown>;
  if (CONSENTS.some((c) => consents[c] !== true)) missing.push("consents");
  const fb = (row.feedback_wanted as string[] | undefined) ?? [];
  if (fb.length < 1 || fb.length > 2) missing.push("feedback_wanted");
  if (missing.length) return reply(400, { error: "missing_fields", fields: missing });

  row.consents = Object.fromEntries(CONSENTS.map((c) => [c, true]));
  row.attend_in_person = true; // confirmed by the in_person consent
  row.status = "new";

  // Keep only the deck details that match the chosen way of sharing it.
  if (row.deck_mode !== "upload") row.deck_path = null;
  if (row.deck_mode !== "link") row.deck_url = null;
  if (row.deck_mode !== "none") { row.problem = null; row.solution = null; row.traction = null; }

  const secret = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}").default || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const db = createClient(Deno.env.get("SUPABASE_URL")!, secret, { auth: { persistSession: false } });

  if (row.deck_mode === "upload") {
    const path = String(row.deck_path ?? "");
    if (!DECK_PATH_RE.test(path)) return reply(400, { error: "missing_fields", fields: ["deck"] });
    const slash = path.lastIndexOf("/");
    const { data: found } = await db.storage.from("pitch-decks").list(path.slice(0, slash), { search: path.slice(slash + 1) });
    if (!found || !found.some((f) => f.name === path.slice(slash + 1))) return reply(400, { error: "deck_not_found" });
  }

  const { error } = await db.from("pitch_applications").insert(row);
  if (error) {
    console.error("submit-application insert", error.code, error.message);
    return reply(400, { error: "rejected" });
  }
  await sendConfirmation(String(row.email), String(row.first_name), String(row.company));
  return reply(201, { ok: true });
});

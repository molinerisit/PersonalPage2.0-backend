import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import dotenv from 'dotenv';
import nodemailer from 'nodemailer';
import fetch from 'node-fetch';
import crypto from 'crypto';
import OpenAI from 'openai';

dotenv.config();
const app = express();
const PORT = process.env.PORT || 8787;

// =======================
//  CORS dinámico
// =======================
const allowList = (process.env.FRONTEND_ORIGIN || '')
  .split(',')
  .map(s => s.trim().replace(/^"+|"+$/g, '')) // quita comillas extra
  .filter(Boolean);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    const ok = allowList.includes(origin);
    cb(ok ? null : new Error('CORS blocked'), ok);
  },
  methods: ['GET','POST','OPTIONS'],
  allowedHeaders: ['Content-Type','Authorization'],
  credentials: false
}));
app.options('*', cors());

// =======================
//  Middlewares comunes
// =======================
app.use(express.json({ limit: '1mb' }));
app.use('/api/', rateLimit({ windowMs: 60_000, max: 12 }));

// =======================
//  Healthcheck
// =======================
app.get('/health', (req, res) => res.json({ ok: true }));

// =======================
//  Mailer helper
// =======================
function mailer(){
  const { SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS } = process.env;
  if(!SMTP_HOST || !SMTP_USER || !SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT || 587),
    secure: String(SMTP_SECURE || 'false') === 'true',
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  });
}

// =======================
//  Captcha helper
// =======================
async function verifyCaptcha(token, ip){
  const ts = process.env.TURNSTILE_SECRET;
  const rc = process.env.RECAPTCHA_SECRET;
  const hc = process.env.HCAPTCHA_SECRET;
  const hasAny = Boolean(ts || rc || hc);
  if(!hasAny) return true; // ⬅️ sin secreto, no se exige captcha

  const body = (secret)=> new URLSearchParams({ secret, response: token || '', remoteip: ip || '' });
  try{
    if (ts){
      const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: body(ts) });
      const j = await r.json(); return !!j.success;
    }else if (rc){
      const r = await fetch('https://www.google.com/recaptcha/api/siteverify', { method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: body(rc) });
      const j = await r.json(); return !!j.success;
    }else{
      const r = await fetch('https://hcaptcha.com/siteverify', { method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: body(hc) });
      const j = await r.json(); return !!j.success;
    }
  }catch{
    return false;
  }
}

// =======================
//  OpenAI init
// =======================
const openai = process.env.OPENAI_API_KEY ? new OpenAI({ apiKey: process.env.OPENAI_API_KEY }) : null;

// =======================
//  Rutas
// =======================
app.post('/api/chat', async (req,res)=>{
  try{
    if(!openai) return res.status(500).json({ error:'Chat deshabilitado: falta OPENAI_API_KEY' });
    const { messages = [], model, temperature = 0.7 } = req.body || {};
    if(!Array.isArray(messages) || messages.length===0) return res.status(400).json({ error:'messages vacío' });

    const ORG_NAME  = process.env.ORG_NAME  || 'Julian Molineris';
    const ORG_EMAIL = process.env.ORG_EMAIL || (process.env.SMTP_USER || 'noreply@example.com');
    const ORG_PHONE = process.env.ORG_PHONE || '';
    const ORG_TZ    = process.env.ORG_TZ    || 'America/Argentina/Cordoba';
    const WHATSAPP  = process.env.WHATSAPP_LINK || '';

    const systemBase = `
Sos el asistente del portafolio de ${ORG_NAME}. Respondé en el idioma del usuario (ES/EN).
DATOS DE CONTACTO (mostralos si preguntan por "mail", "correo", "número", "WhatsApp"):
- Email: ${ORG_EMAIL}
- Teléfono: ${ORG_PHONE}${WHATSAPP ? ` (WhatsApp: ${WHATSAPP})` : ''}

POLÍTICA:
- Si te piden contacto, devolvé estos datos directo.
- Si piden agendar, pedí (solo si falta): nombre, email, fecha (YYYY-MM-DD), hora (HH:MM, TZ=${ORG_TZ}) y duración (min).
- Cuando tengas todo, devolvé también un bloque oculto EXACTO:

<!--JM_ACTION
{"type":"create_meeting","payload":{"name":"<Nombre>","email":"<Email>","date":"YYYY-MM-DD","time":"HH:MM","durationMin":30,"notes":"<opcional>"}}
-->

- Además del bloque, escribí una confirmación breve humana (fecha/hora y próximos pasos).
No inventes enlaces. Mantené respuestas concisas.
    `.trim();

    const finalMessages = [{ role:'system', content: systemBase }, ...messages];

    const r = await openai.chat.completions.create({
      model: model || process.env.OPENAI_MODEL || 'gpt-4o-mini',
      messages: finalMessages,
      temperature: Number(temperature)
    });

    const text = r?.choices?.[0]?.message?.content || '';
    res.json({ ok:true, reply: text, usage: r?.usage });
  }catch(e){ console.error(e); res.status(500).json({ error:'No se pudo completar la respuesta' }); }
});

app.post('/api/contact', async (req,res)=>{
  try{
    const { name, email, message, captchaToken } = req.body || {};
    if(!name || !email || !message) return res.status(400).json({ error:'Faltan campos' });
    const ip = (req.headers['x-forwarded-for']?.toString().split(',')[0]) || req.socket.remoteAddress || '';
    const ok = await verifyCaptcha(captchaToken, ip);
    if(!ok) return res.status(400).json({ error:'CAPTCHA inválido' });
    const to = process.env.MAIL_TO || process.env.SMTP_TO || '';
    const t = mailer();
    if(!t || !to) return res.status(500).json({ error:'Mail no configurado' });
    const info = await t.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to,
      subject: `Nuevo mensaje del portafolio — ${name}`,
      replyTo: email,
      text: `Nombre: ${name}\nEmail: ${email}\n\n${message}`
    });
    res.json({ ok:true, id: info.messageId || true });
  }catch(e){ console.error(e); res.status(500).json({ error:'No se pudo enviar el mensaje' }); }
});

app.post('/api/meeting', async (req,res)=>{
  try{
    const { name, email, date, time, durationMin = 30, notes = '', captchaToken } = req.body || {};
    if(!name || !email || !date || !time) return res.status(400).json({ error:'Faltan campos' });
    const ip = (req.headers['x-forwarded-for']?.toString().split(',')[0]) || req.socket.remoteAddress || '';
    const ok = await verifyCaptcha(captchaToken, ip);
    if(!ok) return res.status(400).json({ error:'CAPTCHA inválido' });
    const to = process.env.MAIL_TO || process.env.SMTP_TO || '';
    const t = mailer();
    if(!t || !to) return res.status(500).json({ error:'Mail no configurado' });
    const tz = process.env.ORG_TZ || 'America/Argentina/Cordoba';
    const startLocal = new Date(`${date}T${time}:00`);
    if(isNaN(startLocal.getTime())) return res.status(400).json({ error:'Fecha/hora inválidas' });
    const endLocal = new Date(startLocal.getTime() + Number(durationMin)*60*1000);
    const dt = (d)=> d.toISOString().replace(/[-:]/g,'').split('.')[0] + 'Z';
    const uid = crypto.randomUUID();
    const organizerName = process.env.ORG_NAME || 'Julian Molineris';
    const organizerEmail = process.env.ORG_EMAIL || (process.env.SMTP_USER || 'noreply@example.com');
    const location = process.env.MEETING_LOCATION || 'Google Meet / Zoom (a coordinar)';
    const summary = process.env.MEETING_SUBJECT || 'Reunión con Julian Molineris';
    const ics = [
      'BEGIN:VCALENDAR','PRODID:-//JulianMolineris//Portfolio//ES','VERSION:2.0','CALSCALE:GREGORIAN','METHOD:REQUEST',
      'BEGIN:VEVENT',`UID:${uid}`,`DTSTAMP:${dt(new Date())}`,`DTSTART:${dt(startLocal)}`,`DTEND:${dt(endLocal)}`,
      `SUMMARY:${summary}`,`DESCRIPTION:${`Solicitante: ${name} <${email}>\n\nNotas:\n${notes}`.replace(/\n/g,'\\n')}`,
      `LOCATION:${location}`,`ORGANIZER;CN=${organizerName}:mailto:${organizerEmail}`,
      `ATTENDEE;CN=${name};ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${email}`,
      'END:VEVENT','END:VCALENDAR'
    ].join('\r\n');
    const recipients = [to, email].filter(Boolean).join(',');
    const info = await t.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to: recipients,
      subject: `${summary} — ${date} ${time} (${tz})`,
      text: `Solicitud de reunión:\n\nNombre: ${name}\nEmail: ${email}\nFecha/Hora: ${date} ${time} (${tz})\nDuración: ${durationMin} min\n\nNotas:\n${notes}`,
      icalEvent: { filename:'invitation.ics', method:'REQUEST', content: ics }
    });
    res.json({ ok:true, id: info.messageId || true });
  }catch(e){ console.error(e); res.status(500).json({ error:'No se pudo enviar la invitación' }); }
});

// =======================
//  Start
// =======================
app.listen(PORT, ()=> console.log(`API escuchando en puerto ${PORT}`));

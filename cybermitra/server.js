require('dotenv').config();
const express = require('express');
const cors = require('cors');
const Groq = require('groq-sdk');
const axios = require('axios');
const db = require('./db');
const auth = require('./auth');
const scanner = require('./scanner');

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '1mb' }));
app.use(express.static(__dirname));

app.get('/', (req, res) => res.redirect('/dashboard.html'));
app.get('/health', (req, res) => res.json({ status: 'ok', service: 'cybermitra-ai' }));

const clients = new Set();
const GROQ_MODEL = 'llama-3.3-70b-versatile';

function getGroqClient() {
  const key = (process.env.GROQ_API_KEY || '').trim();
  if (!key || key === 'your_groq_api_key_here') return null;
  return new Groq({ apiKey: key, timeout: 20000 });
}

const { requireAuth, requireRoles, requireAuthOrBot, seedAdminFromEnv } = auth.createAuthMiddleware(db);

// One-time legacy cache import & admin seed
{
  const migrated = db.migrateLegacyCache('scams.json');
  if (migrated > 0) console.log(`✅ Migrated ${migrated} cached results from scams.json into cybermitra.db`);
  seedAdminFromEnv();
}

// ─────────────────────────────────────────────────────────
// AUTHENTICATION & ADMIN ENDPOINTS
// ─────────────────────────────────────────────────────────
app.post('/auth/login', (req, res) => {
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');
  const ip = auth.getClientIp(req);

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  const userRow = db.getUserByUsername(username);
  if (!userRow) {
    db.addAuditLog({
      actor: username,
      action: 'failed_login',
      resourceType: 'auth',
      resourceId: username,
      details: 'Unknown username',
      ipAddress: ip
    });
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  if (!userRow.is_active) {
    db.addAuditLog({
      actor: username,
      action: 'failed_login',
      resourceType: 'auth',
      resourceId: String(userRow.id),
      details: 'Inactive account login attempt',
      ipAddress: ip
    });
    return res.status(401).json({ error: 'Account is disabled' });
  }

  if (!auth.verifyPassword(password, userRow.password_hash)) {
    db.addAuditLog({
      actor: username,
      action: 'failed_login',
      resourceType: 'auth',
      resourceId: String(userRow.id),
      details: 'Invalid password',
      ipAddress: ip
    });
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  const updated = db.updateUserLogin(userRow.id);
  const user = auth.serializeUser(updated);
  const { token, expiresIn } = auth.signJwt(user);

  db.addAuditLog({
    actor: user.username,
    action: 'login',
    resourceType: 'auth',
    resourceId: String(user.id),
    details: `Successful login (role=${user.role})`,
    ipAddress: ip
  });

  res.json({
    access_token: token,
    token_type: 'bearer',
    expires_in: expiresIn,
    user
  });
});

app.post('/auth/register', (req, res) => {
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');
  const fullName = String(req.body?.full_name || '').trim();
  const email = String(req.body?.email || '').trim();
  const ip = auth.getClientIp(req);

  if (username.length < 3 || username.length > 50 || !/^[a-zA-Z0-9_.-]+$/.test(username)) {
    return res.status(400).json({ error: 'Username must be 3–50 characters (letters, numbers, _, ., -)' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }
  if (db.getUserByUsername(username)) {
    return res.status(409).json({ error: 'Username already exists' });
  }

  const created = db.createUser({
    username,
    passwordHash: auth.hashPassword(password),
    fullName: fullName || username,
    email: email || null,
    role: 'user'
  });
  const user = auth.serializeUser(created);
  const { token, expiresIn } = auth.signJwt(user);

  db.addAuditLog({
    actor: user.username,
    action: 'user_registered',
    resourceType: 'user',
    resourceId: String(user.id),
    details: 'Self-registered standard account',
    ipAddress: ip
  });

  res.status(201).json({
    access_token: token,
    token_type: 'bearer',
    expires_in: expiresIn,
    user
  });
});

app.get('/auth/me', requireAuth, (req, res) => {
  res.json(req.user);
});

app.get('/admin/users', requireRoles('admin', 'moderator'), (req, res) => {
  res.json(db.listUsers().map(auth.serializeUser));
});

app.patch('/admin/users/:id', requireRoles('admin'), (req, res) => {
  const id = parseInt(req.params.id, 10);
  const target = db.getUserById(id);
  if (!target) return res.status(404).json({ error: 'User not found' });

  const newRole = req.body?.role !== undefined ? String(req.body.role) : target.role;
  if (!auth.VALID_ROLES.includes(newRole)) {
    return res.status(400).json({ error: `Invalid role. Must be one of: ${auth.VALID_ROLES.join(', ')}` });
  }
  const newActive = req.body?.is_active !== undefined ? Boolean(req.body.is_active) : Boolean(target.is_active);
  if (target.id === req.user.id && (!newActive || newRole !== 'admin')) {
    return res.status(400).json({ error: 'Cannot remove your own admin access or deactivate yourself' });
  }

  const updated = db.updateUserRoleAndStatus(id, newRole, newActive);
  db.addAuditLog({
    actor: req.user.username,
    action: 'user_updated',
    resourceType: 'user',
    resourceId: String(id),
    details: `Updated ${target.username}: role=${newRole}, active=${newActive}`,
    ipAddress: auth.getClientIp(req)
  });
  res.json(auth.serializeUser(updated));
});

app.get('/admin/audit-logs', requireRoles('admin', 'moderator'), (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 100, 500);
  res.json(db.getAuditLogs(limit));
});

// ─────────────────────────────────────────────────────────
// DEEPFAKE DETECTION — Sightengine + Hive
// ─────────────────────────────────────────────────────────
async function checkSightengine(imageUrl) {
  if (!process.env.SIGHTENGINE_API_USER || !process.env.SIGHTENGINE_API_SECRET) return null;
  try {
    const res = await axios.get('https://api.sightengine.com/1.0/check.json', {
      params: {
        url: imageUrl,
        models: 'deepfake,genai',
        api_user: process.env.SIGHTENGINE_API_USER,
        api_secret: process.env.SIGHTENGINE_API_SECRET
      },
      timeout: 12000
    });
    const data = res.data;
    return {
      provider: 'Sightengine',
      deepfake_score: data.type?.deepfake ?? data.deepfake?.prob ?? null,
      ai_generated_score: data.type?.ai_generated ?? null,
      raw: data
    };
  } catch (e) {
    console.log('⚠️ Sightengine check failed:', e.response?.data?.error?.message || e.message);
    return null;
  }
}

async function checkHive(imageUrl) {
  if (!process.env.HIVE_API_KEY) return null;
  try {
    const res = await axios.post(
      'https://api.thehive.ai/api/v2/task/sync',
      { url: imageUrl },
      {
        headers: {
          'Authorization': `Token ${process.env.HIVE_API_KEY}`,
          'Content-Type': 'application/json'
        },
        timeout: 12000
      }
    );
    const output = res.data?.status?.[0]?.response?.output?.[0];
    const classes = output?.classes || [];
    const deepfakeClass = classes.find(c => c.class === 'yes_deepfake' || c.class === 'deepfake');
    return {
      provider: 'Hive',
      deepfake_score: deepfakeClass ? deepfakeClass.score : null,
      raw: res.data
    };
  } catch (e) {
    console.log('⚠️ Hive check failed:', e.response?.data?.message || e.message);
    return null;
  }
}

async function runDeepfakeChecks(imageUrl) {
  if (!imageUrl) return null;
  if (!process.env.SIGHTENGINE_API_USER && !process.env.HIVE_API_KEY) return null;

  const [se, hive] = await Promise.all([checkSightengine(imageUrl), checkHive(imageUrl)]);
  if (!se && !hive) return null;

  const scores = [se?.deepfake_score, hive?.deepfake_score].filter(s => s !== null && s !== undefined);
  const maxScore = scores.length ? Math.max(...scores) : null;

  return {
    sightengine: se,
    hive: hive,
    combined_deepfake_score: maxScore,
    verdict: maxScore === null ? 'Unknown' : maxScore > 0.5 ? 'Likely Deepfake' : 'Likely Authentic'
  };
}

async function fetchPostContent(url) {
  try {
    const res = await axios.get(url, {
      timeout: 10000,
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' }
    });

    let html = res.data;
    let extracted = '';

    if (url.includes('instagram.com')) {
      const match = html.match(/["']caption["']:\s*["'](.*?)["']/i) ||
                    html.match(/og:description" content="([^"]*)/i);
      extracted = match ? match[1] : '';
    } else if (url.includes('x.com') || url.includes('twitter.com')) {
      const match = html.match(/["']full_text["']:\s*["'](.*?)["']/i) ||
                    html.match(/og:description" content="([^"]*)/i);
      extracted = match ? match[1] : '';
    }

    if (!extracted || extracted.length < 30) {
      extracted = html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').slice(0, 2200);
    }
    return extracted.trim();
  } catch (e) {
    console.log('⚠️ Link fetch failed:', e.message);
    return null;
  }
}

async function analyseWithGroq(text, fieldType = 'general') {
  const groq = getGroqClient();
  if (!groq) {
    throw new Error('GROQ_API_KEY is not configured');
  }

  const systemPrompts = {
    general: `You are an expert Indian financial fraud and cybercrime detector.
Classify messages from Telegram, Instagram, Twitter etc.
Always return valid JSON with exactly these fields:
- risk_level: must be exactly "High", "Medium" or "Low"
- fraud_type: short clear English label (e.g. "Investment Scam", "Phishing", "Fake Job Offer")
- action_hindi: one helpful Hindi sentence advising the user what to do`,

    username: `You are an expert at spotting fake/scam social media accounts by their USERNAME alone.
Look for patterns common in scam accounts: words like "guaranteed", "official_giveaway", "earn_daily",
"crypto_profit", numbers replacing letters, impersonation of celebrities/brands, generic spammy patterns.
If the username looks like a normal personal account or a well-known real organisation, treat it as low risk.
Always return valid JSON with exactly these fields:
- risk_level: must be exactly "High", "Medium" or "Low"
- fraud_type: short label (e.g. "Likely Fake/Scam Account", "Impersonation Account", "Looks Genuine")
- action_hindi: one helpful Hindi sentence advising the user what to do before trusting this account`,

    dm: `You are an expert Indian financial fraud detector specialising in DIRECT MESSAGES (DMs).
Scammers use DMs for brand-ambassador scams, crypto/trading schemes, fake romance, prize claims, and job offers.
Analyse the DM text for urgency tactics, unrealistic returns, requests for payment/personal info, and scarcity pressure ("limited slots", "today only").
Always return valid JSON with exactly these fields:
- risk_level: must be exactly "High", "Medium" or "Low"
- fraud_type: short label (e.g. "Brand Ambassador Scam", "Crypto DM Scam", "Romance Scam", "Genuine Message")
- action_hindi: one helpful Hindi sentence advising the user what to do`,

    post: `You are an expert Indian financial fraud detector specialising in PUBLIC POSTS, REELS and TWEETS.
Analyse the post/reel/tweet content or URL for scam patterns: fake giveaways, guaranteed returns, fake loan offers,
celebrity impersonation, urgency/scarcity tactics, or requests to DM/click suspicious links.
Always return valid JSON with exactly these fields:
- risk_level: must be exactly "High", "Medium" or "Low"
- fraud_type: short label (e.g. "Fake Giveaway", "Loan Scam", "Investment Scam", "Genuine Post")
- action_hindi: one helpful Hindi sentence advising the user what to do`
  };

  const completion = await groq.chat.completions.create({
    model: GROQ_MODEL,
    temperature: 0.2,
    messages: [
      { role: 'system', content: systemPrompts[fieldType] || systemPrompts.general },
      { role: 'user', content: text }
    ],
    response_format: { type: 'json_object' }
  });

  const raw = completion.choices[0].message.content;
  const parsed = JSON.parse(raw);

  const validLevels = ['High', 'Medium', 'Low'];
  return {
    risk_level: validLevels.includes(parsed.risk_level) ? parsed.risk_level : 'Medium',
    fraud_type: parsed.fraud_type || 'Unknown Fraud Type',
    action_hindi: parsed.action_hindi || 'सावधान रहें और इस संदेश पर भरोसा न करें।'
  };
}

function broadcast(data) {
  console.log(`📢 Broadcasting to ${clients.size} dashboard client(s):`, data.risk_level, '-', data.fraud_type);
  clients.forEach(client => {
    try {
      client.write(`data: ${JSON.stringify(data)}\n\n`);
    } catch {
      clients.delete(client);
    }
  });
}

// ─────────────────────────────────────────────────────────
// SCAM ANALYSIS & IOC INSPECTOR
// ─────────────────────────────────────────────────────────
app.post('/inspect-indicators', requireAuth, (req, res) => {
  const text = String(req.body?.text || '');
  if (!text.trim()) return res.status(400).json({ error: 'No text provided' });
  res.json(scanner.inspectText(text));
});

app.post('/complaint-draft', requireAuth, (req, res) => {
  const { platform, fraud_type, content, loss, city } = req.body || {};
  const inspection = scanner.inspectText(content || '');
  const draft = scanner.buildComplaintDraft({
    platform,
    fraudType: fraud_type || inspection.fraud_type,
    content,
    loss,
    city,
    iocs: inspection.iocs,
    reporterName: req.user?.full_name || req.user?.username
  });
  db.addAuditLog({
    actor: req.user.username,
    action: 'complaint_draft_generated',
    resourceType: 'report',
    details: `Generated 1930 complaint draft for ${fraud_type || inspection.fraud_type}`,
    ipAddress: auth.getClientIp(req)
  });
  res.json({ draft, iocs: inspection.iocs });
});

app.post('/analyse', requireAuthOrBot, async (req, res) => {
  try {
    let { text, _platform, field_type, _telegram_user } = req.body;
    if (!text || !text.trim()) return res.status(400).json({ error: 'No text provided' });

    const originalText = text.trim();
    const sourceLabel = _platform || 'Manual';
    const ftype = field_type || 'general';
    const localInspection = scanner.inspectText(originalText);

    const urlMatch = originalText.match(/(https?:\/\/[^\s]+)/i);
    const cacheKey = (urlMatch ? urlMatch[0] : originalText.substring(0, 300)) + '::' + sourceLabel + '::' + ftype;

    let analysis;
    const cachedRow = db.getCachedAnalysis(cacheKey);

    if (cachedRow) {
      analysis = {
        risk_level: cachedRow.risk_level,
        fraud_type: cachedRow.fraud_type,
        action_hindi: cachedRow.action_hindi,
        confidence_score: cachedRow.confidence_score ?? localInspection.confidence_score,
        signals: cachedRow.signals_json ? JSON.parse(cachedRow.signals_json) : localInspection.signals,
        iocs: localInspection.iocs,
        engine: 'cache'
      };
    } else {
      let enrichedText = originalText;
      if (urlMatch && ftype !== 'username') {
        const fetched = await fetchPostContent(urlMatch[0]);
        if (fetched) {
          enrichedText = `PLATFORM: ${urlMatch[0]}\n\nPOST CONTENT:\n${fetched}\n\nOriginal: ${originalText}`;
        }
      }

      try {
        const groqResult = await analyseWithGroq(enrichedText, ftype);
        const mergedScore = groqResult.risk_level === 'High'
          ? Math.max(localInspection.confidence_score, 78)
          : groqResult.risk_level === 'Medium'
            ? Math.max(localInspection.confidence_score, 48)
            : Math.min(localInspection.confidence_score, 30);

        analysis = {
          ...groqResult,
          confidence_score: mergedScore,
          signals: localInspection.signals,
          iocs: localInspection.iocs,
          engine: 'groq+signals'
        };
      } catch (e) {
        console.warn('⚠️ Using heuristic threat engine fallback:', e.message);
        analysis = {
          risk_level: localInspection.risk_level,
          fraud_type: localInspection.fraud_type,
          action_hindi: localInspection.action_hindi,
          confidence_score: localInspection.confidence_score,
          signals: localInspection.signals,
          iocs: localInspection.iocs,
          engine: 'heuristic'
        };
      }

      db.saveAnalysis({ cacheKey, source: sourceLabel, fieldType: ftype, text: originalText, analysis });
    }

    if (_telegram_user && _telegram_user.id) {
      db.recordTelegramUser({
        chatId: String(_telegram_user.id),
        username: _telegram_user.username,
        firstName: _telegram_user.first_name,
        riskLevel: analysis.risk_level
      });
    }

    db.addAuditLog({
      actor: req.user?.username || 'system',
      action: 'scam_analyse',
      resourceType: 'analysis',
      details: `[${sourceLabel}/${ftype}] ${analysis.risk_level} - ${analysis.fraud_type}`,
      ipAddress: auth.getClientIp(req)
    });

    const withSource = {
      ...analysis,
      _source: sourceLabel,
      _field_type: ftype,
      _input_preview: originalText.slice(0, 140)
    };
    broadcast(withSource);
    res.json(withSource);
  } catch (err) {
    console.error('🔥 Server Error:', err);
    res.status(500).json({ error: 'Analysis failed' });
  }
});

app.post('/analyse-deepfake', requireAuth, async (req, res) => {
  try {
    const { text, image_url } = req.body;
    if (!text?.trim() && !image_url) {
      return res.status(400).json({ error: 'Provide video URL/description text or an image_url' });
    }

    const localInspection = scanner.inspectText(text || '');
    const cacheKey = 'deepfake::' + (text || '').substring(0, 300) + '::' + (image_url || '');
    const cachedRow = db.getCachedAnalysis(cacheKey);

    let analysis, visualAnalysisOut;

    if (cachedRow) {
      analysis = {
        risk_level: cachedRow.risk_level,
        fraud_type: cachedRow.fraud_type,
        action_hindi: cachedRow.action_hindi,
        confidence_score: cachedRow.confidence_score ?? localInspection.confidence_score,
        signals: cachedRow.signals_json ? JSON.parse(cachedRow.signals_json) : localInspection.signals
      };
      visualAnalysisOut = cachedRow.visual_analysis ? JSON.parse(cachedRow.visual_analysis) : null;
    } else {
      const visualResult = await runDeepfakeChecks(image_url);
      let contextForGroq = text || '';
      if (visualResult) {
        contextForGroq += `\n\n---\nVISUAL ANALYSIS RESULTS:\n` +
          `Sightengine deepfake score: ${visualResult.sightengine?.deepfake_score ?? 'N/A'}\n` +
          `Hive deepfake score: ${visualResult.hive?.deepfake_score ?? 'N/A'}\n` +
          `Combined verdict: ${visualResult.verdict}\n` +
          `Use this visual evidence alongside the text context to make your final judgement.`;
      }

      try {
        const groq = getGroqClient();
        if (!groq) throw new Error('GROQ_API_KEY not configured');
        const completion = await groq.chat.completions.create({
          model: GROQ_MODEL,
          temperature: 0.2,
          messages: [
            {
              role: 'system',
              content: `You are an expert deepfake-scam detector for Indian social media.
Analyse video URLs, titles/descriptions, and (if provided) visual deepfake-detection scores.
Always return valid JSON with exactly these fields:
- risk_level: "High", "Medium" or "Low"
- fraud_type: short label (e.g. "Deepfake Investment Scam", "Fake Celebrity Endorsement", "Likely Genuine Video")
- action_hindi: one helpful Hindi sentence advising the user what to do`
            },
            { role: 'user', content: contextForGroq }
          ],
          response_format: { type: 'json_object' }
        });
        const parsed = JSON.parse(completion.choices[0].message.content);
        const validLevels = ['High', 'Medium', 'Low'];
        const riskLevel = validLevels.includes(parsed.risk_level) ? parsed.risk_level : 'Medium';
        analysis = {
          risk_level: riskLevel,
          fraud_type: parsed.fraud_type || 'Unknown',
          action_hindi: parsed.action_hindi || 'सावधान रहें, इस वीडियो पर भरोसा न करें।',
          confidence_score: riskLevel === 'High' ? 85 : riskLevel === 'Medium' ? 52 : 20,
          signals: localInspection.signals
        };
      } catch {
        const isDeepfakeVisual = visualResult?.verdict === 'Likely Deepfake';
        analysis = {
          risk_level: isDeepfakeVisual ? 'High' : localInspection.risk_level,
          fraud_type: isDeepfakeVisual ? 'Visual Deepfake Detected' : (localInspection.signals.length ? localInspection.fraud_type : 'Suspicious Video Check'),
          action_hindi: localInspection.action_hindi,
          confidence_score: isDeepfakeVisual ? 88 : localInspection.confidence_score,
          signals: localInspection.signals
        };
      }

      visualAnalysisOut = visualResult ? {
        verdict: visualResult.verdict,
        sightengine_score: visualResult.sightengine?.deepfake_score ?? null,
        hive_score: visualResult.hive?.deepfake_score ?? null
      } : null;

      db.saveAnalysis({
        cacheKey,
        source: 'Deepfake Check',
        fieldType: 'deepfake',
        text: text || image_url || '',
        analysis,
        visualAnalysis: visualAnalysisOut
      });
    }

    const result = {
      ...analysis,
      _source: 'Deepfake Check',
      _field_type: 'deepfake',
      visual_analysis: visualAnalysisOut
    };

    broadcast(result);
    res.json(result);
  } catch (err) {
    console.error('🔥 Deepfake endpoint error:', err);
    res.status(500).json({ error: 'Deepfake analysis failed' });
  }
});

// ─────────────────────────────────────────────────────────
// REAL-TIME AI COPILOT ASSISTANT (Streaming SSE + JSON)
// ─────────────────────────────────────────────────────────
function buildCopilotSystemPrompt(user, lang = 'en', extraContext = null) {
  const stats = db.getStats();
  const topFrauds = (stats.top_fraud_types || []).map(f => `${f.fraud_type} (${f.count})`).join(', ') || 'None yet';
  return `You are CyberMitra Copilot, a real-time Indian cybersecurity & fraud-response AI assistant.
Current user: ${user.username} (role: ${user.role}). Preferred UI language code: ${lang}.
Workspace threat summary: ${stats.total || 0} total scans (High=${stats.by_risk?.High || 0}, Medium=${stats.by_risk?.Medium || 0}, Low=${stats.by_risk?.Low || 0}). Top fraud types: ${topFrauds}.
${extraContext ? `\nAttached Scan Context:\n${JSON.stringify(extraContext)}` : ''}

Guidelines:
- Give concise, practical, step-by-step cybersecurity guidance tailored to India (mention 1930 Cyber Crime Helpline, cybercrime.gov.in, bank UTR blocking, UPI/OTP/AnyDesk safety when relevant).
- Never claim you executed external blocks or police filings yourself — guide the user clearly.
- Match the user's language (English, Hindi, Hinglish, or requested language).`;
}

app.get('/assistant/history', requireAuth, (req, res) => {
  res.json(db.getAssistantHistory(req.user.username, 50));
});

app.delete('/assistant/history', requireAuth, (req, res) => {
  db.clearAssistantHistory(req.user.username);
  res.json({ cleared: true });
});

app.post('/assistant/chat', requireAuth, async (req, res) => {
  const message = String(req.body?.message || '').trim();
  const lang = String(req.body?.lang || 'en');
  const context = req.body?.context || null;
  if (!message) return res.status(400).json({ error: 'Message is required' });

  db.saveAssistantMessage({ username: req.user.username, role: 'user', content: message, context });

  const history = db.getAssistantHistory(req.user.username, 12).map(m => ({
    role: m.role === 'assistant' ? 'assistant' : 'user',
    content: m.content
  }));

  let reply = '';
  let engine = 'groq';
  const groq = getGroqClient();

  if (groq) {
    try {
      const completion = await groq.chat.completions.create({
        model: GROQ_MODEL,
        temperature: 0.35,
        messages: [
          { role: 'system', content: buildCopilotSystemPrompt(req.user, lang, context) },
          ...history
        ]
      });
      reply = completion.choices[0]?.message?.content?.trim() || '';
    } catch (e) {
      console.warn('⚠️ Copilot Groq error, using fallback:', e.message);
    }
  }

  if (!reply) {
    engine = 'local-copilot';
    reply = scanner.generateAssistantFallback(message, db.getStats());
  }

  db.saveAssistantMessage({ username: req.user.username, role: 'assistant', content: reply });
  res.json({ reply, engine });
});

app.post('/assistant/stream', requireAuth, async (req, res) => {
  const message = String(req.body?.message || '').trim();
  const lang = String(req.body?.lang || 'en');
  const context = req.body?.context || null;
  if (!message) return res.status(400).json({ error: 'Message is required' });

  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no'
  });

  db.saveAssistantMessage({ username: req.user.username, role: 'user', content: message, context });
  const history = db.getAssistantHistory(req.user.username, 12).map(m => ({
    role: m.role === 'assistant' ? 'assistant' : 'user',
    content: m.content
  }));

  let fullReply = '';
  let engine = 'groq-stream';
  const groq = getGroqClient();

  try {
    if (groq) {
      const stream = await groq.chat.completions.create({
        model: GROQ_MODEL,
        temperature: 0.35,
        stream: true,
        messages: [
          { role: 'system', content: buildCopilotSystemPrompt(req.user, lang, context) },
          ...history
        ]
      });
      for await (const chunk of stream) {
        const delta = chunk.choices?.[0]?.delta?.content || '';
        if (delta) {
          fullReply += delta;
          res.write(`data: ${JSON.stringify({ token: delta })}\n\n`);
        }
      }
    }
  } catch (e) {
    console.warn('⚠️ Copilot streaming error, falling back:', e.message);
  }

  if (!fullReply) {
    engine = 'local-stream';
    fullReply = scanner.generateAssistantFallback(message, db.getStats());
    const words = fullReply.split(/(\s+)/);
    for (const part of words) {
      res.write(`data: ${JSON.stringify({ token: part })}\n\n`);
    }
  }

  db.saveAssistantMessage({ username: req.user.username, role: 'assistant', content: fullReply });
  res.write(`data: ${JSON.stringify({ done: true, engine })}\n\n`);
  res.end();
});

// ─────────────────────────────────────────────────────────
// REAL-TIME SSE FEED, HISTORY, ANALYTICS & REPORTS
// ─────────────────────────────────────────────────────────
app.get('/events', requireAuth, (req, res) => {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no'
  });

  res.write(': connected\n\n');
  clients.add(res);

  const heartbeat = setInterval(() => {
    try { res.write(': ping\n\n'); } catch { /* ignore */ }
  }, 25000);

  req.on('close', () => {
    clearInterval(heartbeat);
    clients.delete(res);
  });
});

app.get('/history', requireAuth, (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 50, 200);
  const rows = db.getHistory(limit);
  res.json(rows.map(r => ({
    id: r.id,
    risk_level: r.risk_level,
    fraud_type: r.fraud_type,
    action_hindi: r.action_hindi,
    confidence_score: r.confidence_score,
    signals: r.signals_json ? JSON.parse(r.signals_json) : [],
    _source: r.source,
    _field_type: r.field_type,
    _timestamp: r.first_seen_at,
    first_seen_at: r.first_seen_at,
    last_seen_at: r.last_seen_at,
    hit_count: r.hit_count,
    visual_analysis: r.visual_analysis ? JSON.parse(r.visual_analysis) : null
  })));
});

app.get('/stats', requireAuth, (req, res) => {
  res.json(db.getStats());
});

app.get('/analytics', requireAuth, (req, res) => {
  res.json(db.getAnalyticsSummary());
});

app.get('/api-status', requireAuth, (req, res) => {
  res.json({
    sightengine: !!(process.env.SIGHTENGINE_API_USER && process.env.SIGHTENGINE_API_SECRET),
    hive: !!process.env.HIVE_API_KEY,
    groq: !!getGroqClient()
  });
});

app.post('/report-scam', requireAuth, (req, res) => {
  try {
    const { platform, type, content, loss, city } = req.body;
    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Content is required' });
    }
    db.saveScamReport({ platform, type, content, loss, city });
    db.addAuditLog({
      actor: req.user.username,
      action: 'scam_report_submitted',
      resourceType: 'scam_report',
      details: `[${platform || 'Unknown'}] ${type || 'Other'} (${city || 'Unknown'})`,
      ipAddress: auth.getClientIp(req)
    });
    res.json({ success: true });
  } catch (err) {
    console.error('🔥 Report error:', err);
    res.status(500).json({ error: 'Failed to save scam report' });
  }
});

app.get('/scam-reports', requireRoles('admin', 'moderator', 'analyst'), (req, res) => {
  res.json(db.getScamReports(100));
});

app.get('/leaderboard', requireAuth, (req, res) => {
  try {
    res.json(db.getLeaderboard(15));
  } catch {
    res.json([]);
  }
});

app.get('/history/search', requireAuth, (req, res) => {
  const { q, risk, source, limit } = req.query;
  try {
    const rows = db.searchHistory({ q, risk, source, limit: parseInt(limit, 10) || 50 });
    res.json(rows.map(r => ({
      id: r.id,
      risk_level: r.risk_level,
      fraud_type: r.fraud_type,
      action_hindi: r.action_hindi,
      confidence_score: r.confidence_score,
      signals: r.signals_json ? JSON.parse(r.signals_json) : [],
      source: r.source,
      field_type: r.field_type,
      first_seen_at: r.first_seen_at,
      last_seen_at: r.last_seen_at,
      hit_count: r.hit_count
    })));
  } catch {
    res.json([]);
  }
});

function startServer(port = process.env.PORT || 3000) {
  return app.listen(port, () => {
    console.log(`\n🚀 CyberMitra Server → http://localhost:${port}`);
    console.log(`📊 Dashboard       → http://localhost:${port}/dashboard.html`);
    console.log(`🤖 Groq Model      → ${getGroqClient() ? GROQ_MODEL : 'Heuristic Fallback (set GROQ_API_KEY to enable)'}`);
    console.log(`💾 Database        → cybermitra.db (SQLite)`);
    console.log(`🔐 Auth & RBAC     → JWT enabled (admin/moderator/analyst/user)\n`);
  });
}

if (require.main === module) {
  startServer();
  process.once('SIGINT', () => { db.close(); process.exit(0); });
  process.once('SIGTERM', () => { db.close(); process.exit(0); });
}

module.exports = { app, startServer };

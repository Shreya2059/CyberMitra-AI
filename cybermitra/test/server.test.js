const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybermitra-test-'));
process.env.CYBERMITRA_DB_PATH = path.join(tmpDir, 'test.db');
process.env.JWT_SECRET_KEY = 'test-secret-cybermitra-key-32-chars';
process.env.ADMIN_USERNAME = 'testadmin';
process.env.ADMIN_PASSWORD = 'AdminPass123!';
process.env.BOT_API_KEY = 'test-bot-secret';
process.env.GROQ_API_KEY = '';

const { app } = require('../server');
const db = require('../db');

let server;
let baseUrl;

before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, () => {
      const addr = server.address();
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe('CyberMitra AI v5.0 API & RBAC', () => {
  let adminToken = '';
  let userToken = '';

  it('allows public health check and blocks unauthenticated protected routes', async () => {
    const h = await fetch(`${baseUrl}/health`);
    assert.equal(h.status, 200);
    const hj = await h.json();
    assert.equal(hj.status, 'ok');

    const unauth = await fetch(`${baseUrl}/stats`);
    assert.equal(unauth.status, 401);
  });

  it('logs in seeded admin, rejects invalid password, and records audit logs', async () => {
    const bad = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'testadmin', password: 'WrongPassword' })
    });
    assert.equal(bad.status, 401);

    const good = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'testadmin', password: 'AdminPass123!' })
    });
    assert.equal(good.status, 200);
    const data = await good.json();
    assert.ok(data.access_token);
    assert.equal(data.user.role, 'admin');
    adminToken = data.access_token;

    const me = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.equal(me.status, 200);
    assert.equal((await me.json()).username, 'testadmin');
  });

  it('supports user registration and enforces RBAC on admin routes', async () => {
    const reg = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'citizen1', password: 'UserPass123!', full_name: 'Citizen One' })
    });
    assert.equal(reg.status, 201);
    const regData = await reg.json();
    assert.equal(regData.user.role, 'user');
    userToken = regData.access_token;

    const forbidden = await fetch(`${baseUrl}/admin/users`, {
      headers: { Authorization: `Bearer ${userToken}` }
    });
    assert.equal(forbidden.status, 403);

    const allowed = await fetch(`${baseUrl}/admin/users`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.equal(allowed.status, 200);
    const users = await allowed.json();
    assert.ok(users.length >= 2);
  });

  it('analyses scam messages with IOC signals, supports bot key, and generates 1930 complaint draft', async () => {
    const res = await fetch(`${baseUrl}/analyse`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${userToken}`
      },
      body: JSON.stringify({
        text: 'URGENT: Your SBI KYC has expired. Update now: http://sbi-kyc-verify.xyz/update or pay scam@oksbi',
        _platform: 'Telegram/Manual',
        field_type: 'general'
      })
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.risk_level, 'High');
    assert.ok(body.confidence_score >= 55);
    assert.ok(body.signals.length >= 1);
    assert.ok(body.iocs.upi_ids.includes('scam@oksbi'));

    // Bot key authentication works for telegram.js integration
    const botRes = await fetch(`${baseUrl}/analyse`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Bot-Key': 'test-bot-secret'
      },
      body: JSON.stringify({
        text: 'Congratulations! You won Rs 10 lakh lottery! Send Aadhaar and bank details.',
        _platform: 'Telegram Bot'
      })
    });
    assert.equal(botRes.status, 200);

    const draftRes = await fetch(`${baseUrl}/complaint-draft`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${userToken}`
      },
      body: JSON.stringify({
        platform: 'Telegram',
        fraud_type: 'KYC Phishing',
        content: 'Open http://sbi-kyc-verify.xyz and pay scam@oksbi'
      })
    });
    assert.equal(draftRes.status, 200);
    const draftBody = await draftRes.json();
    assert.ok(draftBody.draft.includes('1930'));
    assert.ok(draftBody.draft.includes('scam@oksbi'));
  });

  it('streams real-time AI Copilot responses and stores chat history', async () => {
    const streamRes = await fetch(`${baseUrl}/assistant/stream`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${userToken}`
      },
      body: JSON.stringify({ message: 'How do I report to 1930?', lang: 'en' })
    });
    assert.equal(streamRes.status, 200);
    const sseText = await streamRes.text();
    assert.ok(sseText.includes('1930'));
    assert.ok(sseText.includes('"done":true'));

    const histRes = await fetch(`${baseUrl}/assistant/history`, {
      headers: { Authorization: `Bearer ${userToken}` }
    });
    assert.equal(histRes.status, 200);
    const hist = await histRes.json();
    assert.equal(hist.length, 2);
    assert.equal(hist[0].role, 'user');
    assert.equal(hist[1].role, 'assistant');

    const logsRes = await fetch(`${baseUrl}/admin/audit-logs?limit=50`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.equal(logsRes.status, 200);
    const actions = new Set((await logsRes.json()).map(l => l.action));
    assert.ok(actions.has('admin_seeded'));
    assert.ok(actions.has('failed_login'));
    assert.ok(actions.has('login'));
    assert.ok(actions.has('user_registered'));
    assert.ok(actions.has('scam_analyse'));
    assert.ok(actions.has('complaint_draft_generated'));
  });
});

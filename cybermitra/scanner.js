/**
 * CyberMitra AI – Deterministic Threat Signal & IOC Inspector
 * Extracts URLs, UPI IDs, phone numbers, suspicious domains, and Indian scam indicators.
 * Also provides intelligent offline fallback classification when GROQ_API_KEY is absent.
 */

const URL_REGEX = /(https?:\/\/[^\s<>"{}|\\^`[\]]+)/gi;
const UPI_REGEX = /\b[a-zA-Z0-9._-]{2,64}@(okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank|kotak|pingpay|waaxis|wahdfcbank|wasbi)\b/gi;
const PHONE_REGEX = /(?:\+91[\s-]?)?[6-9]\d{9}\b/g;

const SHORTENER_HOSTS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly'
]);

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.buzz', '.vip', '.loan', '.work', '.cam'];

const PROTECTED_BRANDS = ['sbi', 'hdfc', 'icici', 'axis', 'kotak', 'paytm', 'phonepe', 'gpay', 'aadhaar', 'uidai', 'rbi', 'npci', 'kbc', 'amazon', 'flipkart', 'epfo', 'irctc', 'cbi', 'trai'];

const SCAM_RULES = [
  {
    pattern: /\b(digital\s*arrest|cbi|ncb|customs|fedex|parcel|money\s*laundering|arrest\s*warrant|skype\s*call|video\s*interrogation)\b/i,
    weight: 45,
    signal: 'Digital arrest / fake law-enforcement coercion pattern',
    fraudType: 'Digital Arrest / Extortion Scam',
    hindi: 'यह डिजिटल अरेस्ट या नकली पुलिस/CBI धमकी का घोटाला है। कोई पैसे न भेजें और तुरंत 1930 पर कॉल करें।'
  },
  {
    pattern: /\b(kyc|pan\s*update|aadhaar\s*update|account\s*(?:blocked|suspended|freeze)|verify\s*immediately|update\s*now)\b/i,
    weight: 38,
    signal: 'Urgent banking / KYC suspension lure',
    fraudType: 'KYC / Banking Phishing',
    hindi: 'बैंक कभी लिंक या मैसेज से KYC अपडेट नहीं मांगता। लिंक पर क्लिक न करें और सीधे अपने बैंक से संपर्क करें।'
  },
  {
    pattern: /\b(lottery|lucky\s*draw|kbc|prize|winner|won\s*(?:rs|₹|\$)|claim\s*reward|gift\s*card)\b/i,
    weight: 36,
    signal: 'Fake lottery / prize claim lure',
    fraudType: 'Lottery / Prize Scam',
    hindi: 'यह नकली लॉटरी या इनाम का झांसा है। अपनी आधार, पैन या बैंक जानकारी बिल्कुल साझा न करें।'
  },
  {
    pattern: /\b(work\s*from\s*home|like\s*youtube|earn\s*(?:daily|₹|rs)|no\s*investment|brand\s*ambassador|part\s*time\s*job|task\s*scam|telegram\s*task)\b/i,
    weight: 34,
    signal: 'Fake part-time / task job offer',
    fraudType: 'Fake Job / Task Scam',
    hindi: 'बिना निवेश के रोज़ हजारों रुपये कमाने के दावे धोखाधड़ी होते हैं। किसी भी रजिस्ट्रेशन फीस का भुगतान न करें।'
  },
  {
    pattern: /\b(guaranteed\s*return|10x|double\s*your|vip\s*signals|crypto\s*giveaway|send\s*btc|usdt|forex|97%\s*accuracy)\b/i,
    weight: 36,
    signal: 'Guaranteed crypto / investment return claim',
    fraudType: 'Investment / Crypto Scam',
    hindi: 'निश्चित या कई गुना रिटर्न का वादा करने वाली निवेश योजनाएं फर्जी होती हैं। पैसे निवेश न करें।'
  },
  {
    pattern: /\b(instant\s*loan|no\s*cibil|10\s*mins|aadhaar\+pan|processing\s*fee)\b/i,
    weight: 30,
    signal: 'Predatory instant loan / advance-fee lure',
    fraudType: 'Loan Fraud',
    hindi: 'बिना CIBIL तुरंत लोन देने वाले ऐप्स या मैसेज से सावधान रहें और कोई एडवांस फीस न दें।'
  },
  {
    pattern: /\b(otp|cvv|pin|mpin|upi\s*pin|anydesk|teamviewer|quicksupport|screen\s*share)\b/i,
    weight: 42,
    signal: 'Requests sensitive OTP/PIN or remote-access app',
    fraudType: 'Credential / Remote Access Fraud',
    hindi: 'अपना OTP, PIN या AnyDesk/TeamViewer स्क्रीन शेयर किसी के साथ साझा न करें।'
  },
  {
    pattern: /\b(limited\s*(?:time|slots)|act\s*now|24\s*hours?|urgent|last\s*chance|only\s*\d+\s*left|dm\s*now)\b/i,
    weight: 18,
    signal: 'High-pressure urgency / scarcity tactic',
    fraudType: null,
    hindi: null
  }
];

function inspectText(text = '') {
  const input = String(text || '');
  const urls = [...new Set(input.match(URL_REGEX) || [])];
  const upiIds = [...new Set(input.match(UPI_REGEX) || [])];
  const phones = [...new Set(input.match(PHONE_REGEX) || [])];

  const signals = [];
  let score = 0;
  let primaryFraud = null;
  let primaryHindi = null;

  for (const rule of SCAM_RULES) {
    if (rule.pattern.test(input)) {
      score += rule.weight;
      signals.push(rule.signal);
      if (!primaryFraud && rule.fraudType) {
        primaryFraud = rule.fraudType;
        primaryHindi = rule.hindi;
      }
    }
  }

  // Username scam patterns
  if (/@?[a-z0-9._]*(guaranteed|giveaway|earn_daily|crypto_profit|official_offer|lucky_draw)[a-z0-9._]*/i.test(input)) {
    score += 40;
    signals.push('Suspicious scam/impersonation handle keywords');
    if (!primaryFraud) {
      primaryFraud = 'Likely Fake / Impersonation Account';
      primaryHindi = 'यह अकाउंट नकली या धोखाधड़ी वाला लग रहा है। किसी भी लिंक या पैसे की मांग पर भरोसा न करें।';
    }
  }

  const urlDetails = [];
  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();
      const flags = [];

      if (parsed.protocol === 'http:') {
        score += 12;
        flags.push('Insecure HTTP');
      }
      if (SHORTENER_HOSTS.has(host)) {
        score += 22;
        flags.push('URL Shortener');
      }
      if (host.startsWith('xn--') || host.includes('.xn--')) {
        score += 30;
        flags.push('Punycode/IDN Lookalike');
      }
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        score += 28;
        flags.push('Raw IP Host');
      }
      if (SUSPICIOUS_TLDS.some(tld => host.endsWith(tld))) {
        score += 24;
        flags.push('High-Risk TLD');
      }
      for (const brand of PROTECTED_BRANDS) {
        if (host.includes(brand) && !host.endsWith(`${brand}.co.in`) && !host.endsWith(`${brand}.com`) && !host.endsWith(`${brand}.in`) && !host.endsWith('gov.in')) {
          score += 32;
          flags.push(`Possible '${brand.toUpperCase()}' Brand Lookalike`);
          break;
        }
      }
      if (flags.length) {
        signals.push(`Suspicious URL (${host}): ${flags.join(', ')}`);
      }
      urlDetails.push({ url: rawUrl, host, flags });
    } catch {
      score += 10;
      signals.push(`Malformed URL detected: ${rawUrl}`);
    }
  }

  if (upiIds.length > 0 && score >= 20) {
    score += 12;
    signals.push(`Contains UPI handle(s): ${upiIds.join(', ')}`);
  }

  const confidenceScore = Math.min(Math.max(score, 8), 99);
  let riskLevel = 'Low';
  if (confidenceScore >= 55) riskLevel = 'High';
  else if (confidenceScore >= 28) riskLevel = 'Medium';

  return {
    confidence_score: confidenceScore,
    risk_level: riskLevel,
    fraud_type: primaryFraud || (riskLevel === 'Low' ? 'Looks Genuine / Low Risk' : 'Suspicious Message'),
    action_hindi:
      primaryHindi ||
      (riskLevel === 'Low'
        ? 'संदेश सामान्य लग रहा है, फिर भी अनजान लिंक या OTP साझा करने से बचें।'
        : 'संदेश संदिग्ध लग रहा है। किसी अनजान व्यक्ति को पैसे या व्यक्तिगत जानकारी न भेजें।'),
    signals: [...new Set(signals)],
    iocs: {
      urls: urlDetails,
      upi_ids: upiIds,
      phones
    }
  };
}

function generateAssistantFallback(message, contextSummary = {}) {
  const lower = String(message || '').toLowerCase();
  if (lower.includes('1930') || lower.includes('report') || lower.includes('complaint') || lower.includes('police')) {
    return [
      '**Immediate Steps to Report Cyber Fraud in India:**',
      '1. **Call 1930 immediately** (National Cyber Crime Helpline) — within the "Golden Hour" banks can freeze fraudulent transfers.',
      '2. File an online complaint at **https://cybercrime.gov.in** under *Report Financial Fraud* or *Other Cyber Crime*.',
      '3. Contact your bank\'s fraud desk right away to block your card/UPI/netbanking and note the **UTR / Transaction Reference Number**.',
      '4. Preserve screenshots of chats, scammer URLs, UPI IDs, and SMS headers as evidence.'
    ].join('\n');
  }
  if (lower.includes('clicked') || lower.includes('link') || lower.includes('otp') || lower.includes('anydesk')) {
    return [
      '**Emergency Containment Checklist:**',
      '1. **Disconnect internet** (turn off Wi-Fi/mobile data) immediately if you installed an unknown APK or screen-sharing app (AnyDesk/TeamViewer).',
      '2. Call your bank & **1930** right now to temporarily freeze debit/UPI transactions.',
      '3. Uninstall any suspicious app and change banking/UPI/email passwords from a **different clean device**.',
      '4. Enable 2FA on your email and social accounts and check active sessions.'
    ].join('\n');
  }
  if (lower.includes('digital arrest')) {
    return [
      '**How Digital Arrest Scams Work:**',
      '- Scammers impersonate CBI, Police, Customs, or RBI officials over WhatsApp/Skype video calls claiming your Aadhaar/parcel is linked to crime.',
      '- **Real Indian police/courts NEVER conduct "digital arrests" over video calls or demand money to clear your name.**',
      '- Hang up immediately, block the number, and report on **1930** or **cybercrime.gov.in**.'
    ].join('\n');
  }

  const inspection = inspectText(message);
  if (inspection.signals.length > 0) {
    return [
      `**Quick Threat Assessment:** ${inspection.risk_level} Risk (${inspection.confidence_score}/100) — *${inspection.fraud_type}*`,
      `**Detected Signals:**\n- ${inspection.signals.join('\n- ')}`,
      `**Advice:** ${inspection.action_hindi}`,
      `\nIf money was lost or credentials were shared, call **1930** or file at **cybercrime.gov.in**.`
    ].join('\n\n');
  }

  const total = contextSummary.total ?? 0;
  return [
    `I am **CyberMitra Copilot** (currently tracking **${total}** total threat scans in your workspace).`,
    'Ask me to:',
    '- Analyse a suspicious SMS, WhatsApp/Telegram DM, URL, or UPI ID',
    '- Walk you through **1930** cybercrime reporting or emergency steps after clicking a link',
    '- Draft a bank/police fraud complaint from any detected threat',
    '\n*(Tip: Add `GROQ_API_KEY` in `backend/.env` for live Llama-3.3-70B streaming AI responses.)*'
  ].join('\n');
}

function buildComplaintDraft({ platform, fraudType, content, loss, city, iocs, reporterName }) {
  const dateStr = new Date().toISOString().slice(0, 10);
  const urlList = (iocs?.urls || []).map(u => u.url).join(', ') || 'None extracted';
  const upiList = (iocs?.upi_ids || []).join(', ') || 'None extracted';
  const phoneList = (iocs?.phones || []).join(', ') || 'None extracted';

  return `CYBERCRIME COMPLAINT DRAFT (For 1930 Helpline / cybercrime.gov.in / Bank Nodal Officer)
Date: ${dateStr}
Complainant: ${reporterName || 'Victim / Reporter'}
Location: ${city || '[Enter City, State]'}

1. Incident Summary:
   - Platform / Channel: ${platform || 'Online / Messaging App'}
   - Suspected Fraud Category: ${fraudType || 'Online Financial / Phishing Scam'}
   - Estimated Financial Loss: ${loss ? `INR ${loss}` : 'INR 0 / Attempted Fraud'}

2. Suspicious Message / Evidence Text:
   "${(content || '[Paste exact scam message or URL here]').trim()}"

3. Extracted Technical Indicators (IOCs):
   - URLs / Links: ${urlList}
   - UPI IDs: ${upiList}
   - Phone Numbers: ${phoneList}
   - Bank Transaction / UTR Ref: [Enter UTR / Transaction ID & Timestamp if payment occurred]

4. Action Requested:
   Kindly register this complaint, block/freeze the beneficiary account/UPI/URL, and initiate recovery under the National Cyber Crime Reporting Portal (1930 / cybercrime.gov.in).`;
}

module.exports = {
  inspectText,
  generateAssistantFallback,
  buildComplaintDraft
};

# 🛡️ CyberMitra AI

**Real-time Scam & Deepfake Detection** — AI-powered Telegram bot + web dashboard that helps users identify scam messages, fraudulent social media profiles, and deepfake videos in real time.

Built with **Groq (LLM)** for text/context reasoning, **Sightengine + Hive** for deepfake/AI-image detection, a **Telegram bot** for direct chat-based scanning, and a **SQLite-backed dashboard** for history, stats, and leaderboards — all fully **multilingual** with dark/light mode.

---

## ✨ Features

- 🔍 **Scam Message Analysis** — Paste any suspicious message/DM and get an instant AI-based risk verdict.
- 📸 **Instagram / Twitter (X) Analysis** — Analyse usernames, DMs, posts, and reels for scam patterns.
- 🎭 **Deepfake Video Detection** — Combines Sightengine + Hive AI to score authenticity of images/videos.
- 🤖 **Telegram Bot Integration** — Run scans directly inside Telegram via `telegram.js`.
- 🗂️ **Persistent History** — All results are stored in a local SQLite database (`cybermitra.db`).
- 📊 **Dashboard** — Live stats, searchable history, CSV export, and a community leaderboard.
- 🌐 **Multilingual UI** — Supports Hindi, Marathi, Bengali, English, and more.
- 🌗 **Dark / Light Mode** toggle.
- 🚨 **Scam Reporting** — Users can report new scams to help improve detection.

---

## 🧰 Tech Stack

| Layer            | Technology                          |
|------------------|--------------------------------------|
| Backend          | Node.js, Express 5                   |
| AI / LLM         | Groq SDK (`llama-3.3-70b-versatile`) |
| Deepfake Checks  | Sightengine API, Hive API            |
| Bot              | Telegraf (Telegram Bot Framework)    |
| Database         | SQLite (via `Db.js`)                 |
| Frontend         | HTML, CSS, JS (`dashboard.html`)     |

---

## 📁 Project Structure

```
cybermitra/
├── server.js          # Express server + Groq + deepfake detection API routes
├── telegram.js         # Telegram bot logic
├── Db.js                # SQLite database layer
├── Reset db.js          # Script to reset/clear the database
├── dashboard.html       # Web dashboard (frontend)
├── scams.json           # Legacy scam cache (auto-migrated into DB)
├── package.json
└── .env.example          # Sample environment variables (create your own .env)
```

---

## ⚙️ Setup & Installation

### 1. Clone the repository
```bash
git clone https://github.com/<your-username>/cybermitra-ai.git
cd cybermitra-ai
```

### 2. Install dependencies
```bash
npm install
```

### 3. Configure environment variables
Create a `.env` file in the root folder (see `.env.example`):

```env
GROQ_API_KEY=your_groq_api_key
PORT=3000
TELEGRAM_TOKEN=your_telegram_bot_token
SERVER_URL=http://localhost:3000

# Optional — deepfake detection
SIGHTENGINE_API_USER=your_sightengine_user
SIGHTENGINE_API_SECRET=your_sightengine_secret
HIVE_API_KEY=your_hive_api_key

# Optional
ALERT_CHAT_ID=
MIN_ALERT_LEVEL=Medium
MONITORED_GROUPS=
```

> 🔑 Get free API keys from:
> - [Groq Console](https://console.groq.com)
> - [Sightengine](https://sightengine.com)
> - [The Hive](https://thehive.ai)
> - Telegram bot token from [@BotFather](https://t.me/BotFather)

### 4. Run the server
```bash
npm start
```
Dashboard will be available at: `http://localhost:3000`

### 5. Run the Telegram bot (optional, separate process)
```bash
npm run bot
```

### 6. Run both together
```bash
npm run dev
```

---

## 🗄️ Resetting the Database
```bash
node "Reset db.js"
```

---

## 📌 API Endpoints

| Method | Endpoint             | Description                          |
|--------|----------------------|--------------------------------------|
| POST   | `/analyse`            | Analyse a text message/link for scam risk |
| POST   | `/analyse-deepfake`    | Analyse an image/video for deepfake indicators |
| GET    | `/events`              | Live server-sent events stream       |
| GET    | `/history`             | Fetch scan history                  |
| GET    | `/history/search`      | Search scan history                 |
| GET    | `/stats`               | Dashboard statistics                |
| GET    | `/api-status`          | Check status of connected APIs      |
| POST   | `/report-scam`         | Submit a new scam report            |
| GET    | `/leaderboard`         | Community leaderboard               |

---

## ⚠️ Security Note

- **Never commit your `.env` file.** It's already excluded via `.gitignore`.
- Rotate/regenerate any API keys immediately if they were ever exposed publicly.
- This project is for educational/awareness purposes — always verify scam alerts through official channels.

---

## 🤝 Contributing

Pull requests are welcome! For major changes, please open an issue first to discuss what you'd like to change.

## 📄 License

This project is open-source. Add a license of your choice (MIT recommended) via a `LICENSE` file.

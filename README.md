# 🔒 Lockbox

A small, no-nonsense login system that does the security basics *right*: hashed passwords, SQL-injection-safe queries, session-based auth, account lockout, and optional 2FA — in under 500 lines of code.

No framework magic, no auth-as-a-service, no 40-file boilerplate. Just Express, SQLite, and the handful of libraries that actually matter.

## Features

- **Hashed passwords** — bcrypt with 12 salt rounds, never stored or logged in plain text
- **SQL-injection safe** — every query is parameterized via `better-sqlite3` (no string concatenation, ever)
- **Input validation** — username/email/password rules enforced server-side
- **Session management** — `httpOnly` signed cookies, 2-hour expiry, real logout (session destroyed, not just a redirect)
- **Brute-force protection** — accounts lock for 15 minutes after 5 failed attempts; IP-based rate limiting on auth routes
- **Optional 2FA (TOTP)** — scan a QR code with Google Authenticator / Authy / 1Password, confirm a code, done
- **Zero external setup** — SQLite file-based DB, no Postgres/MySQL server to install

## Tech stack

| Layer       | Choice                                  |
|-------------|------------------------------------------|
| Server      | Node.js + Express                       |
| Database    | SQLite (via `better-sqlite3`)           |
| Passwords   | `bcrypt`                                 |
| Sessions    | `express-session`                       |
| 2FA         | `speakeasy` (TOTP) + `qrcode`            |
| Views       | EJS (server-rendered, no build step)     |

## Quick start

```bash
git clone https://github.com/yourname/lockbox.git
cd lockbox
npm install
cp .env.example .env
```

Open `.env` and set a real `SESSION_SECRET`:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Paste that value in as `SESSION_SECRET`, then start the app:

```bash
npm start
```

Visit **http://localhost:3000** — you'll land on the login page. Click through to register, create an account, and you're in.

## How it works

```
lockbox/
├── server.js          # app entry point, session + rate-limit config
├── db.js              # SQLite connection + schema (auto-creates on first run)
├── routes/
│   └── auth.js        # register, login, 2FA, logout — all the logic lives here
├── views/             # EJS templates (login, register, dashboard, 2FA screens)
├── public/
│   └── style.css       # one shared stylesheet, dark theme
└── db/
    └── lockbox.db      # created automatically — gitignored
```

### Password flow
On registration, the password is hashed with bcrypt before it ever touches the database — the plain text is discarded immediately. On login, the submitted password is compared against the stored hash with `bcrypt.compare`; the original password is never recoverable from what's stored.

### Session flow
A successful login sets a signed, `httpOnly` cookie that the browser can't read via JavaScript and can't be tampered with without invalidating the signature. Logging out destroys the server-side session and clears the cookie — not just a client-side redirect pretending you're logged out.

### 2FA flow
2FA is opt-in. From the dashboard, "Enable 2FA" generates a TOTP secret, shows it as a QR code, and only activates it once you prove you can generate a valid code — so you can't lock yourself out with a bad scan. After that, login becomes a two-step form: password, then a 6-digit code.

### Brute-force protection
Two layers: an IP-based rate limiter (20 requests / 15 min) on all auth routes, and a per-account lockout that kicks in after 5 wrong passwords in a row, independent of IP. Login failures always return the same generic error message regardless of whether the username or the password was wrong, so the app doesn't leak which accounts exist.

## Security notes

This is built to demonstrate solid fundamentals, not to be a production identity platform. Before shipping this for real users, you'd want to add at minimum:

- HTTPS in front of it (the `secure` cookie flag is already wired to `NODE_ENV=production`)
- Email verification on registration
- A password reset flow
- A managed session store for multi-instance deployments (the default `express-session` memory store doesn't survive restarts or scale across processes)

## License

MIT — do whatever you want with it.

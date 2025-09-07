
require('dotenv').config(); 

const express = require('express');
const bcrypt = require('bcrypt');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { db, init } = require('./db');

init();

const app = express();
const PORT = process.env.PORT || 4000;
const NODE_ENV = process.env.NODE_ENV || process.env.NODE || 'development';
const SESSION_SECRET = process.env.SESSION_SECRET || 'change_this_secret';
const BCRYPT_ROUNDS = parseInt(process.env.BCRYPT_ROUNDS || '10', 10);


if (NODE_ENV === 'production') {
  app.set('trust proxy', 1);
}


try {
  app.use(helmet());
} catch (e) {
  console.warn('helmet not installed — skipping. Run: npm install helmet');
}


let authLimiter;
try {
  authLimiter = rateLimit({
    windowMs: 60 * 1000, 
    max: 10,
    message: { error: 'Too many requests, please try again later.' },
  });
} catch (e) {
  console.warn('express-rate-limit not installed — auth endpoints will not be rate-limited. Run: npm install express-rate-limit');
  authLimiter = (req, res, next) => next();
}


app.use(express.json());


app.use(
  cors({
    origin: 'http://localhost:3000', 
    credentials: true,
  })
);


const sessionCookieName = 'sid';
app.use(
  session({
    name: sessionCookieName,
    store: new SQLiteStore({ db: 'sessions.sqlite', dir: './' }),
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      maxAge: 1000 * 60 * 60 * 24,
      httpOnly: true,
      sameSite: NODE_ENV === 'production' ? 'none' : 'lax',
      secure: NODE_ENV === 'production',
    },
  })
);


app.use((req, res, next) => {
  if (NODE_ENV !== 'production') {
    console.log(`${new Date().toISOString()} -> ${req.method} ${req.path}`);
    if (Object.keys(req.body || {}).length) console.log('  body:', req.body);
  }
  next();
});


function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

const findUserByEmail = (email) =>
  new Promise((resolve, reject) => {
    db.get('SELECT * FROM users WHERE email = ?', [email], (err, row) => {
      if (err) return reject(err);
      resolve(row);
    });
  });


app.post('/api/register', authLimiter, async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  if (!isValidEmail(email)) return res.status(400).json({ error: 'Invalid email address' });
  if (typeof password !== 'string' || password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

  try {
    const existing = await findUserByEmail(email);
    if (existing) return res.status(400).json({ error: 'Email already registered' });

    const hashed = await bcrypt.hash(password, BCRYPT_ROUNDS);
    db.run('INSERT INTO users (email, password) VALUES (?, ?)', [email, hashed], function (err) {
      if (err) {
        console.error('DB insert error:', err);
        return res.status(500).json({ error: 'DB insert error' });
      }

      req.session.user = { id: this.lastID, email };
      req.session.save((saveErr) => {
        if (saveErr) {
          console.error('Session save error (register):', saveErr);
          return res.status(500).json({ error: 'Session save error' });
        }
        res.json({ message: 'Registered', user: { id: this.lastID, email } });
      });
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});


app.post('/api/login', authLimiter, async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  if (!isValidEmail(email)) return res.status(400).json({ error: 'Invalid email or password' });

  try {
    const user = await findUserByEmail(email);
    if (!user) return res.status(400).json({ error: 'Invalid email or password' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ error: 'Invalid email or password' });

    req.session.user = { id: user.id, email: user.email };
    req.session.save((err) => {
      if (err) {
        console.error('Session save error (login):', err);
        return res.status(500).json({ error: 'Session save error' });
      }
      res.json({ message: 'Logged in', user: { id: user.id, email: user.email } });
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});


app.get('/api/me', (req, res) => {
  if (req.session && req.session.user) {
    return res.json({ user: req.session.user });
  }
 
  return res.json({ user: null });
});


app.post('/api/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      console.error('Session destroy error:', err);
      return res.status(500).json({ error: 'Logout failed' });
    }
    res.clearCookie(sessionCookieName, {
      path: '/',
      httpOnly: true,
      sameSite: NODE_ENV === 'production' ? 'none' : 'lax',
      secure: NODE_ENV === 'production',
    });
    res.json({ message: 'Logged out' });
  });
});

app.get('/api/dashboard', (req, res) => {
  if (req.session && req.session.user) {
    return res.json({ message: `Welcome ${req.session.user.email}` });
  }
  res.status(401).json({ error: 'Unauthorized' });
});

app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT} (env=${NODE_ENV})`));

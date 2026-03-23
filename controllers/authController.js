// controllers/authController.js
const bcrypt = require('bcryptjs');
const jwt    = require('jsonwebtoken');
const fs     = require('fs');
const path   = require('path');

const USERS_FILE = path.join(__dirname, '../data/users.json');

function readUsers() {
  try {
    if (!fs.existsSync(USERS_FILE)) return [];
    return JSON.parse(fs.readFileSync(USERS_FILE, 'utf-8'));
  } catch(e) { return []; }
}

function writeUsers(users) {
  try { fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2)); } catch(e) {}
}

function makeToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, name: user.name },
    process.env.JWT_SECRET || 'rentlux_secret_2024',
    { expiresIn: '7d' }
  );
}

function makeId() {
  return 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7);
}

// POST /api/auth/register
const register = async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name || !email || !password)
      return res.status(400).json({ success: false, message: 'Name, email and password are required' });

    const users = readUsers();
    if (users.find(u => u.email === email))
      return res.status(409).json({ success: false, message: 'Email already registered' });

    const hashed = await bcrypt.hash(password, 10);
    const user   = { id: makeId(), name, email, password: hashed, createdAt: new Date().toISOString(), savedProperties: [] };
    users.push(user);
    writeUsers(users);

    const token = makeToken(user);
    console.log('[Auth] Registered:', email);
    res.status(201).json({
      success: true,
      message: 'Account created',
      data: { token, user: { id: user.id, name: user.name, email: user.email } },
    });
  } catch(err) {
    console.error('[Auth] Register error:', err.message);
    res.status(500).json({ success: false, message: 'Server error' });
  }
};

// POST /api/auth/login
const login = async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password)
      return res.status(400).json({ success: false, message: 'Email and password are required' });

    const users = readUsers();
    const user  = users.find(u => u.email === email);
    if (!user) return res.status(401).json({ success: false, message: 'Invalid credentials' });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ success: false, message: 'Invalid credentials' });

    const token = makeToken(user);
    console.log('[Auth] Login:', email);
    res.json({
      success: true,
      message: 'Login successful',
      data: { token, user: { id: user.id, name: user.name, email: user.email } },
    });
  } catch(err) {
    console.error('[Auth] Login error:', err.message);
    res.status(500).json({ success: false, message: 'Server error' });
  }
};

// GET /api/auth/google  (demo placeholder)
const googleAuth = (req, res) => {
  const user  = { id: 'google_demo', name: 'Google User', email: 'demo@gmail.com' };
  const token = makeToken(user);
  res.json({ success: true, data: { token, user } });
};

module.exports = { register, login, googleAuth };

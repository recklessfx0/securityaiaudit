const express = require('express'); const jwt = require('jsonwebtoken'); const app = express();
app.use(express.json());
app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  if (!user) return res.status(401).end();
  res.json({ token: jwt.sign({ id: user._id, role: user.role }, 'secret123') });
});
app.get('/me', (req, res) => { const t = jwt.decode(req.headers.authorization.split(' ')[1]); res.json(t); });
app.put('/users/:id', async (req, res) => { await User.findByIdAndUpdate(req.params.id, req.body); res.end(); });
app.get('/go', (req, res) => res.redirect(req.query.url));

async function show(answer){ document.getElementById('chat').innerHTML = answer; }

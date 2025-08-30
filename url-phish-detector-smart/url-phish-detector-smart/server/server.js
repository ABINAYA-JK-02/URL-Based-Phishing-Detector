const express = require('express');
const cors = require('cors');
const bodyParser = require('express').json;
const detector = require('./detector');

const app = express();
app.use(cors());
app.use(bodyParser());

app.get('/api/health', (req, res) => res.json({ ok: true }));

app.post('/api/check', (req, res) => {
  const { url } = req.body || {};
  if (!url) return res.status(400).json({ error: 'missing url' });

  // normalize by adding http if missing so URL parser doesn't fail
  let norm = url;
  if (!/^https?:\/\//i.test(norm)) norm = 'http://' + norm;

  const result = detector.run(norm);
  res.json(result);
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));

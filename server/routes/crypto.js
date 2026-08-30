import express from 'express';
import crypto from 'crypto';
const router = express.Router();

router.post('/hash', (req, res) => {
  const { text } = req.body;
  if (!text) {
    return res.status(400).json({ error: "Matn kiritilmadi" });
  }

  const md5 = crypto.createHash('md5').update(text).digest('hex');
  const sha1 = crypto.createHash('sha1').update(text).digest('hex');
  const sha256 = crypto.createHash('sha256').update(text).digest('hex');
  const base64 = Buffer.from(text).toString('base64');

  res.json({
    originalText: text,
    hashes: {
      md5,
      sha1,
      sha256,
      base64
    }
  });
});

router.post('/password-check', (req, res) => {
  const { password } = req.body;
  if (!password) {
    return res.status(400).json({ error: "Parol kiritilmadi" });
  }

  let score = 0;
  const feedback = [];

  if (password.length >= 8) score += 20;
  if (password.length >= 12) score += 20;
  if (password.length >= 16) score += 10;
  if (/[a-z]/.test(password)) score += 10;
  if (/[A-Z]/.test(password)) score += 15;
  if (/[0-9]/.test(password)) score += 15;
  if (/[^a-zA-Z0-9]/.test(password)) score += 10;

  if (password.length < 8) {
    feedback.push("Parol kamida 8 (tavsiya: 12+) belgidan iborat bo'lishi kerak.");
  }
  if (!/[A-Z]/.test(password)) {
    feedback.push("Katta harflar (A-Z) qo'shing.");
  }
  if (!/[0-9]/.test(password)) {
    feedback.push("Raqamlar (0-9) qo'shing.");
  }
  if (!/[^a-zA-Z0-9]/.test(password)) {
    feedback.push("Maxsus belgilar (!@#$%^&*) qo'shing.");
  }

  let status = "Juda ojiz";
  if (score >= 80) status = "Juda Kuchli (Mukammal)";
  else if (score >= 60) status = "Kuchli";
  else if (score >= 40) status = "O'rtacha";

  res.json({
    score,
    status,
    length: password.length,
    feedback
  });
});

export default router;

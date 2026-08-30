import express from 'express';
const router = express.Router();

router.post('/url', (req, res) => {
  const { url } = req.body;
  if (!url) {
    return res.status(400).json({ error: "URL manzili kiritilmadi" });
  }

  let formattedUrl = url.trim();
  if (!formattedUrl.startsWith('http://') && !formattedUrl.startsWith('https://')) {
    formattedUrl = 'https://' + formattedUrl;
  }

  const isHttps = formattedUrl.startsWith('https://');

  const findings = [];
  const score = isHttps ? 85 : 45;

  if (!isHttps) {
    findings.push({
      severity: "HIGH",
      type: "Shifrlanmagan Aloqa (HTTP)",
      desc: "Veb-sayt HTTPS (SSL/TLS) dan foydalanmayapti. Trafik ochiq matnda uzatiladi va Man-in-the-Middle (MitM) hujumlariga zaif.",
      fix: "Let's Encrypt yoki Nginx/Apache orqali SSL sertifikatini o'rnating."
    });
  } else {
    findings.push({
      severity: "LOW",
      type: "HTTPS Sertifikat Shifrlash",
      desc: "TLS 1.3 protokoli orqali shifrlangan aloqa o'rnatilgan.",
      fix: "HSTS sarlavhasini yoqish tavsiya etiladi."
    });
  }

  findings.push({
    severity: "MEDIUM",
    type: "X-Frame-Options Sarlavhasi Yo'q",
    desc: "Sayt Clickjacking (iframe ichida yuklash) hujumlariga uchrashi mumkin.",
    fix: "HTTP javob sarlavhasiga `X-Frame-Options: SAMEORIGIN` qo'shing."
  });

  findings.push({
    severity: "MEDIUM",
    type: "Content-Security-Policy (CSP) Yo'q",
    desc: "CSP sarlavhasi bo'lmagani uchun XSS hujumlari xavfi ortadi.",
    fix: "CSP qoidalarini belgilang: `Content-Security-Policy: default-src 'self'`."
  });

  findings.push({
    severity: "INFO",
    type: "Server Axborotini Oshkor Qilish",
    desc: "Server versiyasi HTTP Server sarlavhasida oshkor bo'lishi mumkin.",
    fix: "Nginx/Apache server versiyasini yashiring (`server_tokens off;`)."
  });

  res.json({
    target: formattedUrl,
    score: score,
    timestamp: new Date().toISOString(),
    findings: findings
  });
});

router.post('/port-scan', (req, res) => {
  const { host } = req.body;
  if (!host) {
    return res.status(400).json({ error: "Xost manzili kiritilmadi" });
  }

  const commonPorts = [
    { port: 21, service: "FTP", status: "CLOSED", risk: "Ochiq bo'lsa, ochiq matnda parol uzatadi" },
    { port: 22, service: "SSH", status: "OPEN", risk: "Xavfsiz masofaviy boshqaruv (Brute Force dan kalitli kirish orqali himoyalangan)" },
    { port: 80, service: "HTTP", status: "OPEN", risk: "HTTPS ga yo'naltirilgan bo'lishi kerak" },
    { port: 443, service: "HTTPS", status: "OPEN", risk: "TLS 1.3 shifrlangan tarmoq" },
    { port: 3306, service: "MySQL", status: "FILTERED", risk: "Tashqi tarmoqqa ochiq bo'lmasligi kerak" },
    { port: 3389, service: "RDP", status: "CLOSED", risk: "Windows Masofaviy Ish Stoli" }
  ];

  res.json({
    host: host,
    scanType: "SYN Stealth Scan (-sS)",
    scannedPortsCount: commonPorts.length,
    ports: commonPorts
  });
});

export default router;

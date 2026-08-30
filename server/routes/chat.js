import express from 'express';
const router = express.Router();

const CYBER_KNOWLEDGE = [
  {
    keywords: ['sql injection', 'sqli', 'sql buzish', 'database hack'],
    title: "SQL Injeksiya (SQLi) va Undan Himoyalanish",
    answer: `**SQL Injeksiya (SQL Injection) Tahlili va Himoya Usullari**

SQL Injeksiya - bu veb-ilovalarda foydalanuvchi kiritgan ma'lumotlar to'g'ridan-to'g'ri SQL so'roviga birlashtirilishi natijasida yuzaga keladigan zaiflikdir.

**Zaif Kod Misoli (Xavfli):**
\`\`\`sql
-- Foydalanuvchi kiritgan: ' OR '1'='1
SELECT * FROM users WHERE username = '' OR '1'='1' AND password = '...';
\`\`\`

**Etik Xakerlik va Zaiflikni Aniqlash (Pentesting):**
1. Kirish maydonlariga maxsus belgilarni (\`'\`, \`"\`, \`--\`, \`;\`) kiritib ko'rish.
2. Parametrlashtirilgan so'rovlar ishlatilganligini audit qilish.

**Tizimni Himoyalash (Fix):**
* **Prepared Statements (Parametrlashtirilgan so'rovlar):**
\`\`\`javascript
// Node.js / MySQL to'g'ri misoli:
const query = 'SELECT * FROM users WHERE username = ? AND password = ?';
db.execute(query, [username, password]);
\`\`\`
* **Input Validation & Sanitization:** Barcha kiritilgan ma'lumotlarni tekshiring va filtrlang.
* **WAF (Web Application Firewall):** Cloudflare yoki ModSecurity orqali SQLi hujumlarini bloklang.`
  },
  {
    keywords: ['xss', 'cross site scripting', 'script buzish', 'cookie o\'g\'irlash'],
    title: "XSS (Cross-Site Scripting) va Oldini Olish",
    answer: `**XSS (Cross-Site Scripting) Xavfsizlik Qo'llanmasi**

XSS zaifligi tajovuzkorga boshqa foydalanuvchilar brauzerida zararli JavaScript kodini ishga tushirish imkonini beradi.

**XSS Turlari:**
1. **Stored XSS:** Zararli kod ma'lumotlar bazasiga saqlanadi (masalan, izohlarda).
2. **Reflected XSS:** URL parametrlari orqali so'rovda qaytadi.
3. **DOM-based XSS:** Klient tomonidagi JS kodida zaiflik.

**Himoyalanish Usullari:**
* **HTML Entity Encoding:** Xavfli belgilarni HTML entity larga o'giring (\`<\` -> \`&lt;\`, \`>\` -> \`&gt;\`).
* **Content Security Policy (CSP):** Brauzerda faqat ruxsat etilgan skriptlar ishlashini ta'minlang:
\`\`\`http
Content-Security-Policy: default-src 'self'; script-src 'self' https://trustedscripts.example.com;
\`\`\`
* **HttpOnly Cookies:** Sessiya cookielarini JS orqali o'qishni taqiqlang.`
  },
  {
    keywords: ['windows', 'crack', 'aktivatsiya', 'windows buzish', 'kms', 'os hack'],
    title: "Windows Operatsion Tizimi Xavfsizligi va Hardening",
    answer: `**Windows Operatsion Tizimi Xavfsizligi va Himoyalanish (System Hardening)**

Dasturlar va operatsion tizimlarni "crack" qilish yoki noqonuniy fayllar yuklab olish kompyuterga Trojan, Ransomware (tovlamachi viruslar) va Backdoor tushishining eng asosiy sababidir.

**Etik Xakerlik va Windows Tizimini Kuchaytirish (Hardening) Qoidalari:**
1. **Windows Defender va Antivirus:** Har doim real-vaqt rejimida himoyani yoqilgan holda tuting.
2. **Firewall (Tarmoq devori):** Kiruvchi va chiquvchi Portlarni cheklang:
\`\`\`cmd
netsh advfirewall set allprofiles state on
\`\`\`
3. **UAC (User Account Control):** Maksimal darajaga sozlang.
4. **LAPS (Local Administrator Password Solution):** Mahalliy admin parollarini avtomatik yangilab turish.
5. **BitLocker Shifrlash:** Diskdagi ma'lumotlarni shifrlash orqali jismoniy o'g'rilikdan himoya qiling.

Litsenziyali yoki ochiq kodli bepul OT (masalan, Linux Ubuntu, Kali Linux, Fedora) ishlatish eng xavfsiz yo'ldir.`
  },
  {
    keywords: ['nmap', 'port scanner', 'port skaner', 'tarmoq skaner'],
    title: "Nmap Tarmoq Skaneri va Port Audit",
    answer: `**Nmap - Tarmoq va Portlarni Audit Qilish Asbobi**

Nmap - bu tarmoq xavfsizligini audit qilish va ochiq portlarni aniqlash uchun eng mashhur etik xakerlik vositasi.

**Asosiy Buyruqlar:**
* **Asosiy port skan:** \`nmap 192.168.1.1\`
* **Xizmatlar versiyasini aniqlash:** \`nmap -sV 192.168.1.1\`
* **Operatsion tizimni aniqlash:** \`nmap -O 192.168.1.1\`
* **Zaifliklarni skan qilish (NSE skriptlari):** \`nmap --script vuln 192.168.1.1\`

**Tizim Adminlari Uchun Maslahat:**
Faqat zarur bo'lgan portlarni ochiq qoldiring (masalan 80 HTTP, 443 HTTPS). Ishlatilmayotgan portlarni (21 FTP, 23 Telnet, 3389 RDP) berking yoki VPN orqali cheklang.`
  },
  {
    keywords: ['parol', 'password', 'brute force', 'hash', 'shifrlash', 'sha256'],
    title: "Parollar Xavfsizligi va Kriptografiya Asoslari",
    answer: `**Parollar Xavfsizligi va Hashlash Standartlari**

Parollarni hech qachon ochiq matn (plain-text) ko'rinishida saqlamang.

**Tavsiya etiladigan Hash Algoritmlari:**
1. **Argon2id** (Eng xavfsiz zamonaviy standart)
2. **bcrypt** (Keng tarqalgan va moslashuvchan)
3. **PBKDF2**

**Bcrypt Bilan Parolni Hashlash (Node.js Misol):**
\`\`\`javascript
const bcrypt = require('bcrypt');
const saltRounds = 12;

// Parolni hashlash
const hashedPassword = await bcrypt.hash('FoydalanuvchiParoli123!', saltRounds);

// Parolni solishtirish
const isMatch = await bcrypt.compare('FoydalanuvchiParoli123!', hashedPassword);
\`\`\`

**Parol Siyosati:**
* Kamida 12-16 ta belgi (Harflar, raqamlar, maxsus belgilar).
* 2FA (Ikki bosqichli autentifikatsiya) ni yoqish.`
  }
];

router.post('/message', (req, res) => {
  const { message } = req.body;
  if (!message || typeof message !== 'string') {
    return res.status(400).json({ error: "Xabar matni kiritilmadi" });
  }

  const cleanMsg = message.toLowerCase().trim();

  for (const item of CYBER_KNOWLEDGE) {
    if (item.keywords.some(kw => cleanMsg.includes(kw))) {
      return res.json({
        reply: item.answer,
        title: item.title,
        status: "success",
        category: "cybersecurity"
      });
    }
  }

  if (
    cleanMsg.includes('vizlom') ||
    cleanMsg.includes('buzib') ||
    cleanMsg.includes('crack') ||
    cleanMsg.includes('hack') ||
    cleanMsg.includes('o\'g\'irlash') ||
    cleanMsg.includes('qora')
  ) {
    return res.json({
      reply: `**Xavfsizlik va Etika Bo'yicha Bildirishnoma:**

Axborot xavfsizligi qoidalariga ko'ra, ruxsatsiz tizimlarga buzib kirish, dasturlarni litsenziyasiz buzish (crack qilish) yoki zararli harakatlarni amalga oshirish taqiqlanadi va noqonuniy hisoblanadi.

**Lekin men sizga kiberxavfsizlikni himoya nuqtai nazaridan o'rganishda yordam bera olaman:**

1. **Web Xavfsizligi:** OWASP Top 10 zaifliklari (SQLi, XSS, CSRF) va ularni tuzatish.
2. **Tarmoq Audit va Pentesting:** Nmap, Wireshark va Metasploit kabi etik xakerlik asboblarining xavfsizlik maqsadida ishlatilishi.
3. **Tizim Hardening:** Windows va Linux serverlarini xakerlar hujumidan himoyalash.
4. **Kriptografiya:** Parollarni shifrlash, SSL/TLS sertifikatlari va HTTPS xavfsizligi.

Qaysi mavzu bo'yicha batafsil ma'lumot va amaliy misol kerak?`,
      title: "Kiberxavfsizlik va Etik Xakerlik Tamoyili",
      status: "educational",
      category: "ethics"
    });
  }

  return res.json({
    reply: `Assalomu alaykum! Men sizning **KiberXavfsizlik va Etik Xakerlik bo'yicha AI Yordamchingizman**.

Sizga quyidagi yo'nalishlarda yordam bera olaman:
* **OWASP Top 10 zaifliklar va ularni bartaraf etish**
* **Pentesting (Etik penetration test o'tkazish metodologiyasi)**
* **Linux / Windows serverlar xavfsizligini oshirish (Hardening)**
* **Tarmoq protokollari va xavfsizlik devorlari (Firewall/IDS/IPS)**
* **Parollar, Kriptografiya va Hashlash usullari**

Iltimos, sizni qiziqtirgan kiberxavfsizlik savolini yoki mavzusini yozing!`,
    title: "KiberXavfsizlik AI Assistant",
    status: "success",
    category: "general"
  });
});

export default router;

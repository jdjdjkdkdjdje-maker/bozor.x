import express from 'express';
import cors from 'cors';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

import chatRoutes from './routes/chat.js';
import scanRoutes from './routes/scan.js';
import cryptoRoutes from './routes/crypto.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

// API Endpoints
app.use('/api/chat', chatRoutes);
app.use('/api/scan', scanRoutes);
app.use('/api/crypto', cryptoRoutes);

app.get('/api/status', (req, res) => {
  res.json({
    status: "ONLINE",
    app: "CyberSec AI - Etik Xakerlik va Kiberxavfsizlik Yordamchisi",
    version: "1.0.0",
    time: new Date().toISOString()
  });
});

// Serve frontend build
const distPath = path.join(__dirname, '../dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('*', (req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });
}

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[CyberSec AI Server] Listening on http://0.0.0.0:${PORT}`);
});

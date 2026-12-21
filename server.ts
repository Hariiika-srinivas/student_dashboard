import 'dotenv/config';
import express, { type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApiApp, haversineDistanceMeters } from './api/index.ts';

export { createApiApp, haversineDistanceMeters };

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

async function startServer() {
  const app = createApiApp();
  if (IS_PROD) {
    const distPath = path.resolve(__dirname, 'dist');
    const publicMediapipePath = path.resolve(__dirname, 'public', 'mediapipe');
    const setStaticHeaders = (res: Response, filePath: string) => {
      if (filePath.endsWith('.wasm')) res.setHeader('Content-Type', 'application/wasm');
      else if (filePath.endsWith('.js') || filePath.endsWith('.mjs')) res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      else if (filePath.endsWith('.task')) res.setHeader('Content-Type', 'application/octet-stream');
    };
    app.use(express.static(distPath, { setHeaders: setStaticHeaders }));
    if (fs.existsSync(publicMediapipePath)) {
      app.use('/mediapipe', express.static(publicMediapipePath, { setHeaders: setStaticHeaders }));
    }
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VeriCampus Smart Attendance server running on http://0.0.0.0:${PORT}`);
  });
}

if (!process.env.VERCEL && process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  void startServer();
}

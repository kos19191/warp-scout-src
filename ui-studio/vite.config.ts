import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SAVED_LAYOUT_PATH = path.join(__dirname, 'saved-layout.json');
const MIGRATION_PLAN_PATH = path.join(__dirname, 'MIGRATION_PLAN.md');

function studioSavePlugin(): Plugin {
  return {
    name: 'wilyscout-studio-save-api',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        if (req.url === '/api/layout' && req.method === 'GET') {
          if (fs.existsSync(SAVED_LAYOUT_PATH)) {
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            res.end(fs.readFileSync(SAVED_LAYOUT_PATH, 'utf-8'));
          } else {
            res.statusCode = 204;
            res.end();
          }
          return;
        }

        if (req.url === '/api/save-layout' && req.method === 'POST') {
          let body = '';
          req.on('data', (chunk) => {
            body += chunk.toString();
          });
          req.on('end', () => {
            try {
              const payload = JSON.parse(body);
              if (payload.layout) {
                fs.writeFileSync(
                  SAVED_LAYOUT_PATH,
                  JSON.stringify(payload.layout, null, 2) + '\n',
                  'utf-8'
                );
              }
              if (typeof payload.migrationMarkdown === 'string') {
                fs.writeFileSync(MIGRATION_PLAN_PATH, payload.migrationMarkdown, 'utf-8');
              }
              res.setHeader('Content-Type', 'application/json; charset=utf-8');
              res.end(
                JSON.stringify({
                  ok: true,
                  savedFiles: ['ui-studio/saved-layout.json', 'ui-studio/MIGRATION_PLAN.md'],
                })
              );
            } catch (err) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json; charset=utf-8');
              res.end(JSON.stringify({ ok: false, error: String(err) }));
            }
          });
          return;
        }

        next();
      });
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [react(), studioSavePlugin()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    allowedHosts: true,
    cors: true,
  },
  preview: {
    host: '0.0.0.0',
    port: 5173,
    allowedHosts: true,
  },
});

import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "path";
import {
  APP_SHELL_FILE,
  servesCrawlerPage,
  toAppShell,
} from "./vite-plugins/appShell";

// Every address except the home page gets app.html: index.html with its
// crawler text swapped for a text-free loading shell (see
// vite-plugins/appShell.ts).
// - build: writes dist/app.html next to the final dist/index.html, which
//   nginx.prod.conf serves for every route but `/`.
// - dev: Vite's SPA fallback rewrites a route like /scheduler to /index.html;
//   this answers those with the shell instead, before Vite renders index.html.
function appShell(): Plugin {
  let outDir = "dist";
  return {
    name: "hadal-app-shell",
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir);
    },
    writeBundle() {
      const indexPath = path.join(outDir, "index.html");
      const html = fs.readFileSync(indexPath, "utf8");
      fs.writeFileSync(path.join(outDir, APP_SHELL_FILE), toAppShell(html));
    },
    configureServer(server) {
      // A post hook runs after Vite's SPA fallback (which has already pointed
      // req.url at /index.html) and before the middleware that serves it.
      return () => {
        server.middlewares.use((req, res, next) => {
          const original = req.originalUrl ?? req.url ?? "/";
          if (
            req.url !== "/index.html" ||
            servesCrawlerPage(original, req.headers.cookie)
          ) {
            return next();
          }
          const source = fs.readFileSync(
            path.join(server.config.root, "index.html"),
            "utf8"
          );
          server
            .transformIndexHtml(original, toAppShell(source))
            .then((html) => {
              res.statusCode = 200;
              res.setHeader("Content-Type", "text/html");
              res.end(html);
            })
            .catch(next);
        });
      };
    },
  };
}

// https://vite.dev/config/
export default defineConfig(({ command }) => ({
  plugins: [react(), appShell()],

  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
    // Prefer the TypeScript source files over stale compiled JS siblings.
    // This lets imports like `./App` resolve to `App.tsx` instead of `App.js`.
    extensions: [".mjs", ".tsx", ".ts", ".jsx", ".js", ".json"],
  },

  server: {
    // macOS Docker bind mounts don't forward host file-change events into the
    // Linux container, so Vite's watcher misses edits and HMR goes stale until
    // a manual container restart. When VITE_USE_POLLING=true (set only on the
    // dev container — see infra/docker-compose.dev.yml) fall back to polling so
    // HMR works. Native `npm run dev` leaves this off: FS events work there and
    // polling just burns CPU.
    watch:
      process.env.VITE_USE_POLLING === "true"
        ? { usePolling: true, interval: 120 }
        : undefined,

    // Pre-transform the modules every page hits so the first browser
    // request doesn't cascade through them serially.
    warmup: {
      clientFiles: [
        "./src/main.tsx",
        "./src/App.tsx",
        "./src/auth/AuthContext.tsx",
        "./src/auth/Login.tsx",
        "./src/components/Layout.tsx",
        "./src/components/Header.tsx",
        "./src/components/ProtectedRoute.tsx",
      ],
    },

    proxy: {
      // A regex, so only paths under /api/ are proxied. The plain "/api"
      // prefix also caught the app's own /api-keys page, which then failed to
      // load on a refresh in dev.
      "^/api/": "http://localhost:8080",
      "/gmail": "http://localhost:8080",
      "^/outlook/": "http://localhost:8080",
      "/oauth": "http://localhost:8080",
      "/ws": "ws://localhost:8080",
    },
  },

  // Pre-bundle deps used by every page so the first cold load doesn't
  // discover them lazily and trigger a re-bundle mid-session.
  optimizeDeps: {
    include: ["react", "react-dom", "react-router-dom", "jwt-decode"],
  },

  build: {
    target: "es2022",
    sourcemap: false,
    chunkSizeWarningLimit: 1000,
    // Strip all console.* calls and debugger statements from the PRODUCTION
    // bundle so internal logging never reaches an end user's dev console.
    // Vite 8 uses Rolldown; dropConsole/dropDebugger live in its minifier's
    // compress options. Dev (`vite serve`) keeps full logging.
    rolldownOptions:
      command === "build"
        ? {
            output: {
              minify: {
                compress: { dropConsole: true, dropDebugger: true },
                mangle: true,
                codegen: { removeWhitespace: true },
              },
            },
          }
        : {},
  },
}));

'use strict';
const { app, BrowserWindow, Menu, shell, session, systemPreferences } = require('electron');
const path = require('path');

const APP_URL = process.env.AURORA_URL || require('./config.json').url;
const APP_ORIGIN = new URL(APP_URL).origin;
// Dominios que necesitan abrirse dentro de la app para iniciar sesión.
const AUTH_HOSTS = ['accounts.google.com', 'appleid.apple.com'];

const isAppUrl = u => { try { return new URL(u).origin === APP_ORIGIN; } catch { return false; } };
const isAuthUrl = u => { try { return AUTH_HOSTS.includes(new URL(u).hostname); } catch { return false; } };

if (!app.requestSingleInstanceLock()) app.quit();

let win = null;

function createWindow() {
  win = new BrowserWindow({
    width: 1100,
    height: 820,
    minWidth: 380,
    minHeight: 560,
    backgroundColor: '#f5f6f2',
    title: 'Aurora',
    icon: path.join(__dirname, 'build', 'icon.png'),
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true }
  });

  // Google bloquea los navegadores embebidos: se quita "Electron" del identificador.
  const ua = win.webContents.getUserAgent().replace(/\sElectron\/\S+/, '').replace(/\saurora-app\/\S+/, '');
  win.webContents.setUserAgent(ua);

  win.webContents.setWindowOpenHandler(({ url }) => {
    if (isAuthUrl(url) || isAppUrl(url)) return { action: 'allow' };
    shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => {
    if (!isAppUrl(url) && !isAuthUrl(url)) { e.preventDefault(); shell.openExternal(url); }
  });
  win.webContents.on('did-fail-load', (_e, code, _desc, url, isMain) => {
    if (isMain && code !== -3 && isAppUrl(url)) {
      win.loadFile(path.join(__dirname, 'offline.html'), { query: { url: APP_URL } });
    }
  });

  win.loadURL(APP_URL);
  win.on('closed', () => { win = null; });
}

function buildMenu() {
  const mac = process.platform === 'darwin';
  const template = [
    ...(mac ? [{ role: 'appMenu' }] : []),
    { role: 'editMenu' },
    { label: 'Ver', submenu: [
      { role: 'reload', label: 'Recargar' }, { role: 'forceReload', label: 'Recargar sin caché' },
      { type: 'separator' },
      { role: 'resetZoom', label: 'Tamaño real' }, { role: 'zoomIn', label: 'Acercar' }, { role: 'zoomOut', label: 'Alejar' },
      { type: 'separator' }, { role: 'togglefullscreen', label: 'Pantalla completa' }
    ] },
    { role: 'windowMenu' }
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

app.whenReady().then(async () => {
  // Solo el micrófono (para las llamadas) y el portapapeles, y solo para Aurora.
  const allowed = ['media', 'audioCapture', 'clipboard-sanitized-write', 'fullscreen'];
  session.defaultSession.setPermissionRequestHandler((_wc, permission, cb, details) =>
    cb(allowed.includes(permission) && isAppUrl(details.requestingUrl || APP_URL)));
  session.defaultSession.setPermissionCheckHandler((_wc, permission, origin) =>
    allowed.includes(permission) && isAppUrl(origin));

  if (process.platform === 'darwin') {
    try { await systemPreferences.askForMediaAccess('microphone'); } catch { /* el usuario decidirá luego */ }
  }
  buildMenu();
  createWindow();
});

app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.on('activate', () => { if (!win) createWindow(); });
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });

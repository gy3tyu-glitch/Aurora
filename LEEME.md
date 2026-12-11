# Aurora para escritorio

Aplicación independiente (Electron) que abre Aurora en su propia ventana, con su icono y su entrada en el Dock o la barra de tareas.

## Probarla en tu Mac
1. Instala Node.js 18 o superior (https://nodejs.org).
2. En esta carpeta, abre la Terminal y ejecuta:
   ```
   npm install
   npm start
   ```

## Crear el instalador
- Mac:      `npm run build:mac`  → `dist/Aurora-1.0.0.dmg` (o `-arm64.dmg` según tu Mac)
- Windows:  `npm run build:win`  → `dist/Aurora Setup 1.0.0.exe` (conviene ejecutarlo en Windows)

### Primera vez que la abres en Mac
Como la app no está firmada con una cuenta de Apple Developer, macOS puede decir que no se puede verificar.
Haz clic derecho sobre Aurora → **Abrir** → **Abrir**. Solo hace falta una vez.

## Cambiar la dirección de Aurora
Edita `config.json` (campo `url`) y vuelve a crear el instalador.

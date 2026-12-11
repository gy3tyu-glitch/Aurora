# Aurora para macOS

Asistente web con Gemini, registro de usuarios y una cuenta reservada para el creador.

## Requisitos
- Node.js 18 o superior.
- Una clave de Google AI Studio.

## Configuración inicial
1. Abre `.env` con un editor de texto.
2. Coloca tu clave en `GEMINI_API_KEY`.
3. Sustituye `CREATOR_EMAIL` por tu correo privado.
4. Sustituye `CREATOR_PASSWORD` por una contraseña exclusiva y segura de al menos 12 caracteres.
5. Guarda el archivo.

La cuenta cuyo correo coincide con `CREATOR_EMAIL` se prepara como cuenta Creador al iniciar el servidor. Ese correo queda bloqueado para el registro público. Los demás usuarios pueden crear una cuenta con su propio correo y contraseña.

## Ejecutar en macOS
1. Abre la carpeta Aurora.
2. Haz doble clic en `Ejecutar Aurora.command`.
3. La primera vez se instalarán las dependencias.
4. Abre `http://localhost:3000` si el navegador no se abre automáticamente.

## Cuentas y privacidad
- Las contraseñas se guardan con scrypt y salt; no se almacenan en texto plano.
- Las sesiones usan una cookie HttpOnly firmada.
- Los historiales del navegador se separan por cuenta en ese navegador.
- Las cuentas y sus contraseñas se guardan localmente en `data/users.json`; la clave de firma de sesión se guarda en `data/session-secret.txt`. No borres la carpeta `data/` mientras quieras conservar las cuentas.
- No se envían correos de verificación ni recuperación de contraseña: el registro solo comprueba el formato del correo. Para publicar Aurora en internet, hace falta añadir HTTPS, verificación de correo, recuperación segura, límites de intentos y almacenamiento de usuarios en una base de datos administrada.

## Créditos
La interfaz muestra: “Creado por Jimmy Gaona, Claude, ChatGPT y Gemini”.


## Inicio de sesión con Google y Apple

Aurora mantiene el acceso por correo y contraseña y añade acceso social. Las credenciales de los proveedores se configuran en `.env`; nunca publiques ese archivo.

### Google (también funciona en localhost)
1. Crea un proyecto en Google Cloud y configura la pantalla de consentimiento OAuth.
2. Crea un identificador de cliente OAuth de tipo **Aplicación web**.
3. En **Orígenes autorizados de JavaScript**, añade `http://localhost:3000`.
4. Copia el **ID de cliente** (no el secreto) en `GOOGLE_CLIENT_ID` dentro de `.env`.
5. Reinicia Aurora. El servidor valida el ID token de Google antes de abrir la sesión.

### Apple (requiere web pública HTTPS)
Apple no admite `localhost` como dominio de retorno para este flujo web. Para activarlo, Aurora debe estar publicada en un dominio HTTPS propio. Además, Apple exige una cuenta del Apple Developer Program, un App ID principal con Sign in with Apple habilitado y un Services ID asociado al dominio y a la URL de retorno.
1. En Apple Developer, habilita Sign in with Apple para un App ID.
2. Crea un **Services ID** y asócialo a ese App ID.
3. Registra y verifica el dominio público y registra la URL de retorno exacta, por ejemplo `https://tu-dominio.example/`.
4. Coloca el identificador del Services ID en `APPLE_CLIENT_ID`.
5. Coloca la URL exacta registrada en `APPLE_REDIRECT_URI`.
6. Reinicia Aurora en el servidor publicado.

Ejemplo de variables (reemplaza los valores de ejemplo):

```env
GOOGLE_CLIENT_ID=tu-id-de-cliente.apps.googleusercontent.com
APPLE_CLIENT_ID=com.tuempresa.aurora.web
APPLE_REDIRECT_URI=https://tu-dominio.example/
```

Si un correo ya tiene una cuenta local, Aurora no vincula automáticamente el acceso social por coincidencia de correo. Primero debe iniciarse sesión con el método existente; esto evita que otra identidad se apropie de una cuenta. Las identidades sociales nuevas crean una cuenta independiente.

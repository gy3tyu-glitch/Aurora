#!/bin/bash

# Inicia Aurora desde macOS con doble clic.
cd "$(dirname "$0")" || exit 1

clear
 echo "======================================"
 echo "          INICIANDO AURORA"
 echo "======================================"
 echo

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "ERROR: No se encontró Node.js o npm."
  echo "Instala Node.js y vuelve a abrir este archivo."
  echo
  read -r -p "Presiona Enter para cerrar..."
  exit 1
fi

if [ ! -f ".env" ]; then
  echo "ERROR: No existe el archivo .env en esta carpeta."
  echo "Coloca el archivo .env junto a server.js y vuelve a intentarlo."
  echo
  read -r -p "Presiona Enter para cerrar..."
  exit 1
fi

if [ ! -d "node_modules" ]; then
  echo "Instalando los componentes necesarios (solo la primera vez)..."
  npm install || {
    echo
    echo "No se pudieron instalar los componentes. Revisa tu conexión."
    read -r -p "Presiona Enter para cerrar..."
    exit 1
  }
fi

echo "Aurora se está iniciando..."
echo "Cuando esté lista, se abrirá http://localhost:3000"
echo "Para apagar Aurora, presiona Control + C en esta ventana."
echo

(sleep 2; open "http://localhost:3000") >/dev/null 2>&1 &
npm start

 echo
 echo "Aurora se ha detenido."
 read -r -p "Presiona Enter para cerrar..."

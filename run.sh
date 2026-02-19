#!/bin/bash
# VulnScan Pro - Script de instalación y arranque
# Para Kali Linux

echo "
╔═══════════════════════════════════════════╗
║         VulnScan Pro - Setup              ║
║   Plataforma de análisis de seguridad     ║
╚═══════════════════════════════════════════╝
"

# Colores
GREEN='\033[0;32m'
CYAN='\033[0;36m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}[*] Instalando dependencias Python...${NC}"
pip3 install flask --break-system-packages 2>/dev/null || pip3 install flask

echo -e "${CYAN}[*] Verificando herramientas de seguridad...${NC}"

TOOLS=("nmap" "nikto" "gobuster" "whatweb" "smbclient" "enum4linux" "dnsenum" "theharvester" "hydra")
MISSING=()

for tool in "${TOOLS[@]}"; do
    if command -v "$tool" &> /dev/null; then
        echo -e "  ${GREEN}✓${NC} $tool"
    else
        echo -e "  ${RED}✗${NC} $tool (no instalado)"
        MISSING+=("$tool")
    fi
done

if [ ${#MISSING[@]} -gt 0 ]; then
    echo ""
    echo -e "${YELLOW}[!] Herramientas faltantes: ${MISSING[*]}${NC}"
    echo -e "${YELLOW}[!] Instala con: sudo apt install -y ${MISSING[*]}${NC}"
fi

echo ""
echo -e "${CYAN}[*] Creando directorio de reportes...${NC}"
mkdir -p reports

echo ""
echo -e "${GREEN}[+] Iniciando VulnScan Pro en http://127.0.0.1:5000${NC}"
echo -e "${YELLOW}[!] Solo usar en entornos controlados (VulnHub, CTF, Labs)${NC}"
echo ""
echo -e "    Abre tu navegador en: ${CYAN}http://localhost:5000${NC}"
echo ""

# Ejecutar con sudo para que nmap pueda usar raw sockets
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}[!] Considera ejecutar con sudo para mejores resultados de nmap${NC}"
fi

python3 app.py

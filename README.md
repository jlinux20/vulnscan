# VulnScan Pro 🔍
### Plataforma web de análisis de vulnerabilidades para entornos controlados

---

## ⚠️ AVISO LEGAL
Este proyecto es **SOLO para entornos controlados**: VulnHub, TryHackMe, HackTheBox, CTFs y laboratorios propios.
Usar estas herramientas en sistemas sin autorización es **ILEGAL**.

---

## 🚀 Instalación rápida en Kali Linux

```bash
# 1. Clona o copia la carpeta del proyecto
cd vulnscan/

# 2. Instala Flask
pip3 install flask --break-system-packages

# 3. Instala herramientas de seguridad (la mayoría ya vienen en Kali)
sudo apt update && sudo apt install -y nmap nikto gobuster whatweb smbclient enum4linux dnsenum theharvester hydra

# 4. Ejecuta (con sudo para mejores resultados de nmap)
sudo python3 app.py
# o usa el script:
sudo bash run.sh

# 5. Abre el navegador en:
# http://localhost:5000
```

---

## 🛠️ Herramientas incluidas

| Herramienta | Tipo | ¿Qué hace? |
|-------------|------|------------|
| **nmap** | Red | Escanea puertos abiertos, detecta servicios y versiones |
| **nikto** | Web | Busca vulnerabilidades en servidores web |
| **gobuster** | Web | Encuentra directorios y archivos ocultos |
| **whatweb** | Web | Identifica tecnologías del servidor web |
| **smbclient** | SMB | Enumera shares de Windows/Samba |
| **enum4linux** | SMB | Enumeración completa de sistemas Windows/Linux |
| **dnsenum** | DNS | Enumeración de registros DNS |
| **theHarvester** | OSINT | Recolección de información pública |
| **hydra** | Brute | Fuerza bruta de credenciales (manual) |

---

## 🎯 Cómo usar

1. **Levanta tu máquina VulnHub** (en VirtualBox/VMware)
2. **Encuentra la IP** de la máquina víctima (usa `netdiscover -r 192.168.1.0/24`)
3. **Abre VulnScan Pro** en `http://localhost:5000`
4. **Ingresa la IP** en el campo "Objetivo"
5. **Selecciona intensidad**: Stealth (lento/sigiloso), Normal (recomendado), Agresivo (rápido/ruidoso)
6. **Elige las herramientas** que quieres ejecutar
7. **Haz click en "INICIAR ESCANEO"**
8. Observa los resultados en tiempo real en las pestañas

---

## 📁 Estructura del proyecto

```
vulnscan/
├── app.py              # Servidor Flask principal
├── run.sh              # Script de arranque
├── requirements.txt    # Dependencias Python
├── templates/
│   └── index.html      # Interfaz web completa
└── reports/            # Reportes JSON guardados automáticamente
```

---

## 🔧 Expandir el proyecto (ideas para aprender)

### Agregar más herramientas en app.py:
```python
# Ejemplo: agregar masscan
if 'masscan' in selected_tools:
    cmd = f"masscan {target} -p1-65535 --rate=1000"
    output = run_command(cmd, scan_id, 'masscan', timeout=120)
    results['masscan'] = output
```

### Agregar análisis de CVEs:
```python
# Conectar con searchsploit para encontrar exploits
cmd = f"searchsploit {service_name} --json"
```

### Integrar con Metasploit:
```bash
# Desde terminal, después del escaneo:
msfconsole -q -x "use auxiliary/scanner/smb/smb_ms17_010; set RHOSTS <IP>; run"
```

---

## 📊 API del servidor

| Endpoint | Método | Descripción |
|----------|--------|-------------|
| `/` | GET | Interfaz web |
| `/api/scan` | POST | Inicia un nuevo escaneo |
| `/api/status/<id>` | GET | Estado del escaneo |
| `/api/scans` | GET | Lista todos los escaneos |
| `/api/report/<id>` | GET | Descarga reporte JSON |
| `/api/check_tools` | GET | Verifica herramientas instaladas |

---

## 🎓 Flujo de aprendizaje recomendado

```
1. nmap          → ¿Qué puertos/servicios tiene?
2. nikto/gobuster → ¿Hay web? ¿Qué vulnerabilidades?
3. enum4linux    → ¿Hay SMB? ¿Qué usuarios/shares?
4. searchsploit  → ¿Qué exploits existen para esos servicios?
5. metasploit    → ¿Puedo explotar alguna vulnerabilidad?
6. escalada      → ¿Puedo obtener root/admin?
```

---

*Proyecto educativo - VulnScan Pro v1.0*

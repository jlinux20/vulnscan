#!/usr/bin/env python3
"""
VulnScan Pro - Plataforma de análisis de vulnerabilidades
Para uso en entornos controlados (VulnHub, CTF, laboratorios)
"""

from flask import Flask, render_template, request, jsonify, send_file
import subprocess
import threading
import json
import os
import re
import datetime
import ipaddress
from pathlib import Path

app = Flask(__name__)
app.secret_key = 'vulnscan_lab_key_2024'

# Almacén de escaneos en memoria
scans = {}

REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)

def is_valid_target(target):
    """Valida que el target sea una IP o hostname válido"""
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        # Verificar si es hostname válido
        hostname_regex = re.compile(
            r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$'
        )
        return bool(hostname_regex.match(target))

def run_command(cmd, scan_id, tool_name, timeout=300):
    """Ejecuta un comando y actualiza el estado del escaneo"""
    try:
        scans[scan_id]['tools'][tool_name]['status'] = 'running'
        scans[scan_id]['tools'][tool_name]['output'] = []
        
        process = subprocess.Popen(
            cmd, shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        
        output_lines = []
        for line in iter(process.stdout.readline, ''):
            line = line.rstrip()
            if line:
                output_lines.append(line)
                scans[scan_id]['tools'][tool_name]['output'].append(line)
        
        process.wait(timeout=timeout)
        
        scans[scan_id]['tools'][tool_name]['status'] = 'done'
        scans[scan_id]['tools'][tool_name]['return_code'] = process.returncode
        
        return '\n'.join(output_lines)
        
    except subprocess.TimeoutExpired:
        process.kill()
        scans[scan_id]['tools'][tool_name]['status'] = 'timeout'
        return "TIMEOUT: El escaneo tomó demasiado tiempo"
    except FileNotFoundError:
        scans[scan_id]['tools'][tool_name]['status'] = 'not_found'
        return f"ERROR: Herramienta no encontrada. Instala con: sudo apt install {tool_name}"
    except Exception as e:
        scans[scan_id]['tools'][tool_name]['status'] = 'error'
        return f"ERROR: {str(e)}"

def parse_nmap_results(output):
    """Extrae puertos abiertos del output de nmap"""
    ports = []
    for line in output.split('\n'):
        match = re.match(r'(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)', line)
        if match:
            ports.append({
                'port': match.group(1),
                'protocol': match.group(2),
                'service': match.group(3),
                'version': match.group(4).strip()
            })
    return ports

def run_full_scan(scan_id, target, selected_tools, intensity):
    """Orquesta todos los escaneos en paralelo/secuencial"""
    
    scans[scan_id]['status'] = 'running'
    scans[scan_id]['start_time'] = datetime.datetime.now().isoformat()
    
    # Intensidad: afecta parámetros de nmap
    intensity_flags = {
        'stealth': '-T2 -sS',
        'normal': '-T3 -sV',
        'aggressive': '-T4 -A -sV'
    }
    nmap_flags = intensity_flags.get(intensity, '-T3 -sV')
    
    results = {}
    
    # === NMAP - Siempre primero ===
    if 'nmap' in selected_tools:
        print(f"[*] Iniciando nmap en {target}")
        cmd = f"nmap {nmap_flags} -p- --open {target}"
        output = run_command(cmd, scan_id, 'nmap', timeout=600)
        results['nmap'] = output
        results['open_ports'] = parse_nmap_results(output)
    
    # === NIKTO - Web scanner ===
    if 'nikto' in selected_tools:
        print(f"[*] Iniciando nikto en {target}")
        cmd = f"nikto -h {target} -timeout 10"
        output = run_command(cmd, scan_id, 'nikto', timeout=300)
        results['nikto'] = output
    
    # === GOBUSTER - Directory bruteforce ===
    if 'gobuster' in selected_tools:
        print(f"[*] Iniciando gobuster en {target}")
        wordlist = "/usr/share/wordlists/dirb/common.txt"
        if not os.path.exists(wordlist):
            wordlist = "/usr/share/dirb/wordlists/common.txt"
        cmd = f"gobuster dir -u http://{target} -w {wordlist} -t 20 -q"
        output = run_command(cmd, scan_id, 'gobuster', timeout=300)
        results['gobuster'] = output
    
    # === WhatWeb - Fingerprinting web ===
    if 'whatweb' in selected_tools:
        print(f"[*] Iniciando whatweb en {target}")
        cmd = f"whatweb -a 3 {target}"
        output = run_command(cmd, scan_id, 'whatweb', timeout=60)
        results['whatweb'] = output
    
    # === SMBClient - Shares ===
    if 'smbclient' in selected_tools:
        print(f"[*] Enumerando SMB en {target}")
        cmd = f"smbclient -L //{target} -N 2>&1"
        output = run_command(cmd, scan_id, 'smbclient', timeout=30)
        results['smbclient'] = output
    
    # === Enum4linux - Linux/Windows enumeration ===
    if 'enum4linux' in selected_tools:
        print(f"[*] Iniciando enum4linux en {target}")
        cmd = f"enum4linux -a {target}"
        output = run_command(cmd, scan_id, 'enum4linux', timeout=120)
        results['enum4linux'] = output
    
    # === DNSenum ===
    if 'dnsenum' in selected_tools:
        print(f"[*] Enumerando DNS en {target}")
        cmd = f"dnsenum {target} 2>&1"
        output = run_command(cmd, scan_id, 'dnsenum', timeout=60)
        results['dnsenum'] = output
    
    # === theHarvester - OSINT ===
    if 'theharvester' in selected_tools:
        print(f"[*] Iniciando theHarvester en {target}")
        cmd = f"theHarvester -d {target} -b all -l 50 2>&1"
        output = run_command(cmd, scan_id, 'theharvester', timeout=120)
        results['theharvester'] = output
    
    # === Hydra - Login brute force (solo si hay puertos conocidos) ===
    if 'hydra' in selected_tools:
        scans[scan_id]['tools']['hydra']['status'] = 'skipped'
        scans[scan_id]['tools']['hydra']['output'] = [
            "Hydra requiere configuración manual de usuario/wordlist.",
            "Usa: hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://<target>"
        ]
    
    # Guardar reporte
    scans[scan_id]['results'] = results
    scans[scan_id]['status'] = 'completed'
    scans[scan_id]['end_time'] = datetime.datetime.now().isoformat()
    
    # Generar archivo de reporte
    save_report(scan_id, target, results)
    print(f"[+] Escaneo {scan_id} completado")

def save_report(scan_id, target, results):
    """Guarda el reporte en JSON"""
    report = {
        'scan_id': scan_id,
        'target': target,
        'timestamp': datetime.datetime.now().isoformat(),
        'results': results,
        'scan_info': scans[scan_id]
    }
    report_path = REPORTS_DIR / f"{scan_id}.json"
    with open(report_path, 'w') as f:
        json.dump(report, f, indent=2)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def start_scan():
    """Inicia un nuevo escaneo"""
    data = request.json
    target = data.get('target', '').strip()
    selected_tools = data.get('tools', ['nmap'])
    intensity = data.get('intensity', 'normal')
    
    if not target:
        return jsonify({'error': 'Target requerido'}), 400
    
    if not is_valid_target(target):
        return jsonify({'error': 'Target inválido. Usa una IP o hostname válido'}), 400
    
    # Crear ID único para este escaneo
    scan_id = f"scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{target.replace('.', '_')}"
    
    # Inicializar estado
    scans[scan_id] = {
        'target': target,
        'status': 'initializing',
        'intensity': intensity,
        'tools': {tool: {'status': 'pending', 'output': []} for tool in selected_tools},
        'results': {},
        'start_time': None,
        'end_time': None
    }
    
    # Ejecutar en thread separado
    thread = threading.Thread(
        target=run_full_scan,
        args=(scan_id, target, selected_tools, intensity),
        daemon=True
    )
    thread.start()
    
    return jsonify({'scan_id': scan_id, 'message': f'Escaneo iniciado en {target}'})

@app.route('/api/status/<scan_id>')
def get_status(scan_id):
    """Retorna el estado actual del escaneo"""
    if scan_id not in scans:
        return jsonify({'error': 'Escaneo no encontrado'}), 404
    return jsonify(scans[scan_id])

@app.route('/api/scans')
def list_scans():
    """Lista todos los escaneos"""
    scan_list = []
    for sid, sdata in scans.items():
        scan_list.append({
            'id': sid,
            'target': sdata['target'],
            'status': sdata['status'],
            'start_time': sdata.get('start_time'),
            'end_time': sdata.get('end_time')
        })
    return jsonify(sorted(scan_list, key=lambda x: x.get('start_time') or '', reverse=True))

@app.route('/api/report/<scan_id>')
def get_report(scan_id):
    """Descarga el reporte JSON"""
    report_path = REPORTS_DIR / f"{scan_id}.json"
    if report_path.exists():
        return send_file(report_path, as_attachment=True)
    return jsonify({'error': 'Reporte no encontrado'}), 404

@app.route('/api/check_tools')
def check_tools():
    """Verifica qué herramientas están instaladas"""
    tools_to_check = ['nmap', 'nikto', 'gobuster', 'whatweb', 'smbclient', 
                      'enum4linux', 'dnsenum', 'theHarvester', 'hydra', 'metasploit']
    
    status = {}
    for tool in tools_to_check:
        result = subprocess.run(f"which {tool}", shell=True, capture_output=True, text=True)
        status[tool] = result.returncode == 0
    
    return jsonify(status)

if __name__ == '__main__':
    print("""
╔═══════════════════════════════════════╗
║         VulnScan Pro v1.0             ║
║   Solo para entornos controlados      ║
╚═══════════════════════════════════════╝
    """)
    app.run(host='127.0.0.1', port=5000, debug=True)

#!/usr/bin/env python3
"""VulnScan Pro v1.1"""
from flask import Flask, render_template, request, jsonify, send_file
import subprocess, threading, json, os, re, datetime, ipaddress
from pathlib import Path

app = Flask(__name__)
app.secret_key = 'vulnscan_lab_key_2024'
scans = {}
REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)

def is_valid_target(target):
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return bool(re.match(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$', target))

def run_command(cmd, scan_id, tool_name, timeout=300):
    try:
        scans[scan_id]['tools'][tool_name]['status'] = 'running'
        scans[scan_id]['tools'][tool_name]['output'] = scans[scan_id]['tools'][tool_name].get('output', [])
        process = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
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
        return "TIMEOUT: demasiado tiempo"
    except Exception as e:
        scans[scan_id]['tools'][tool_name]['status'] = 'error'
        return f"ERROR: {str(e)}"

def parse_nmap_results(output):
    ports = []
    for line in output.split('\n'):
        clean = re.sub(r'\x1b\[[0-9;]*m', '', line)
        match = re.match(r'\s*(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)', clean)
        if match:
            ports.append({'port': match.group(1), 'protocol': match.group(2), 'service': match.group(3), 'version': match.group(4).strip()})
    return ports

def run_full_scan(scan_id, target, selected_tools, intensity):
    scans[scan_id]['status'] = 'running'
    scans[scan_id]['start_time'] = datetime.datetime.now().isoformat()
    results = {}

    if 'nmap' in selected_tools:
        # Fase 1: puertos comunes rapidos
        scans[scan_id]['tools']['nmap']['output'] = ['[FASE 1] Escaneo rápido de puertos comunes...']
        cmd_q = f"nmap -T4 --open -p 21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443,8888 {target}"
        out_q = run_command(cmd_q, scan_id, 'nmap', timeout=60)
        quick_ports = parse_nmap_results(out_q)

        # Fase 2: todos los puertos
        scans[scan_id]['tools']['nmap']['output'].append('[FASE 2] Escaneando todos los puertos (-p-)...')
        scans[scan_id]['tools']['nmap']['status'] = 'running'
        timing = '-T2' if intensity=='stealth' else ('-T4' if intensity=='aggressive' else '-T3')
        cmd_f = f"nmap {timing} -sV -p- --open {target}"
        timeout_f = 900 if intensity=='stealth' else 600
        out_f = run_command(cmd_f, scan_id, 'nmap', timeout=timeout_f)
        full_ports = parse_nmap_results(out_f)

        # Fase 3 aggressive: OS + scripts solo en puertos encontrados
        out_os = ""
        if intensity == 'aggressive' and full_ports:
            scans[scan_id]['tools']['nmap']['output'].append('[FASE 3] OS detection + scripts...')
            scans[scan_id]['tools']['nmap']['status'] = 'running'
            plist = ','.join([p['port'] for p in full_ports])
            cmd_os = f"nmap -T4 -O --script=default -p {plist} {target}"
            out_os = run_command(cmd_os, scan_id, 'nmap', timeout=120)

        results['nmap'] = f"=== FASE 1 (comunes) ===\n{out_q}\n\n=== FASE 2 (completo) ===\n{out_f}"
        if out_os:
            results['nmap'] += f"\n\n=== FASE 3 (OS+Scripts) ===\n{out_os}"
        results['open_ports'] = full_ports if full_ports else quick_ports
        print(f"[+] Nmap: {len(results['open_ports'])} puertos: {[p['port'] for p in results['open_ports']]}")

    open_ports = results.get('open_ports', [])
    web_ports = [p['port'] for p in open_ports if p['service'].lower() in ('http','https','http-alt','ssl/http') or p['port'] in ('80','443','8080','8443','8000','8888')]

    if 'nikto' in selected_tools:
        ports_to_scan = web_ports[:3] if web_ports else ['80']
        out_parts = []
        for port in ports_to_scan:
            proto = 'https' if port in ('443','8443') else 'http'
            scans[scan_id]['tools']['nikto']['output'] = [f'Escaneando {proto}://{target}:{port}...']
            scans[scan_id]['tools']['nikto']['status'] = 'running'
            out = run_command(f"nikto -h {proto}://{target}:{port} -timeout 10 -maxtime 120", scan_id, 'nikto', 150)
            out_parts.append(f"=== {proto}://{target}:{port} ===\n{out}")
        results['nikto'] = '\n\n'.join(out_parts)

    if 'gobuster' in selected_tools:
        wl = "/usr/share/wordlists/dirb/common.txt"
        if not os.path.exists(wl): wl = "/usr/share/dirb/wordlists/common.txt"
        ports_to_scan = web_ports[:2] if web_ports else ['80']
        out_parts = []
        for port in ports_to_scan:
            proto = 'https' if port in ('443','8443') else 'http'
            scans[scan_id]['tools']['gobuster']['status'] = 'running'
            out = run_command(f"gobuster dir -u {proto}://{target}:{port} -w {wl} -t 20 -q --timeout 5s", scan_id, 'gobuster', 200)
            out_parts.append(f"=== {proto}://{target}:{port} ===\n{out}")
        results['gobuster'] = '\n\n'.join(out_parts)

    if 'whatweb' in selected_tools:
        ports_to_scan = web_ports[:3] if web_ports else ['80']
        out_parts = []
        for port in ports_to_scan:
            proto = 'https' if port in ('443','8443') else 'http'
            scans[scan_id]['tools']['whatweb']['status'] = 'running'
            out = run_command(f"whatweb -a 3 {proto}://{target}:{port}", scan_id, 'whatweb', 60)
            out_parts.append(out)
        results['whatweb'] = '\n'.join(out_parts)

    if 'smbclient' in selected_tools:
        results['smbclient'] = run_command(f"smbclient -L //{target} -N 2>&1", scan_id, 'smbclient', 30)

    if 'enum4linux' in selected_tools:
        results['enum4linux'] = run_command(f"enum4linux -a {target}", scan_id, 'enum4linux', 120)

    if 'dnsenum' in selected_tools:
        results['dnsenum'] = run_command(f"dnsenum {target} 2>&1", scan_id, 'dnsenum', 60)

    if 'theharvester' in selected_tools:
        # Solo fuentes que no necesitan API ni internet externo
        results['theharvester'] = run_command(f"theHarvester -d {target} -b bing,duckduckgo -l 50 2>&1", scan_id, 'theharvester', 60)

    if 'hydra' in selected_tools:
        scans[scan_id]['tools']['hydra']['status'] = 'skipped'
        scans[scan_id]['tools']['hydra']['output'] = [
            "Hydra requiere configuración manual de usuario/wordlist.",
            f"SSH:  hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://{target}",
            f"FTP:  hydra -l admin -P /usr/share/wordlists/rockyou.txt ftp://{target}",
            f"HTTP: hydra -l admin -P /usr/share/wordlists/rockyou.txt http-get://{target}",
        ]

    scans[scan_id]['results'] = results
    scans[scan_id]['status'] = 'completed'
    scans[scan_id]['end_time'] = datetime.datetime.now().isoformat()

    report = {'scan_id': scan_id, 'target': target, 'timestamp': datetime.datetime.now().isoformat(),
              'results': results, 'scan_info': scans[scan_id]}
    with open(REPORTS_DIR / f"{scan_id}.json", 'w') as f:
        json.dump(report, f, indent=2)
    print(f"[+] Escaneo {scan_id} completado")

# ================================================================
# RUTAS
# ================================================================
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def start_scan():
    data = request.json
    target = data.get('target', '').strip()
    selected_tools = data.get('tools', ['nmap'])
    intensity = data.get('intensity', 'normal')
    if not target:
        return jsonify({'error': 'Target requerido'}), 400
    if not is_valid_target(target):
        return jsonify({'error': 'Target inválido'}), 400
    scan_id = f"scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{target.replace('.', '_')}"
    scans[scan_id] = {'target': target, 'status': 'initializing', 'intensity': intensity,
                      'tools': {t: {'status': 'pending', 'output': []} for t in selected_tools},
                      'results': {}, 'start_time': None, 'end_time': None}
    threading.Thread(target=run_full_scan, args=(scan_id, target, selected_tools, intensity), daemon=True).start()
    return jsonify({'scan_id': scan_id, 'message': f'Escaneo iniciado en {target}'})

@app.route('/api/status/<scan_id>')
def get_status(scan_id):
    if scan_id not in scans:
        rp = REPORTS_DIR / f"{scan_id}.json"
        if rp.exists():
            with open(rp) as f: data = json.load(f)
            scans[scan_id] = data.get('scan_info', data)
            return jsonify(scans[scan_id])
        return jsonify({'error': 'No encontrado'}), 404
    return jsonify(scans[scan_id])

@app.route('/api/scans')
def list_scans():
    scan_list = [{'id': sid, 'target': s['target'], 'status': s['status'],
                  'start_time': s.get('start_time'), 'end_time': s.get('end_time')}
                 for sid, s in scans.items()]
    return jsonify(sorted(scan_list, key=lambda x: x.get('start_time') or '', reverse=True))

@app.route('/api/reports/saved')
def list_saved_reports():
    saved = []
    for fp in REPORTS_DIR.glob("*.json"):
        try:
            with open(fp) as f: data = json.load(f)
            saved.append({'id': data.get('scan_id', fp.stem), 'target': data.get('target','?'),
                          'timestamp': data.get('timestamp',''), 'status': data.get('scan_info',{}).get('status','?'),
                          'ports_found': len(data.get('results',{}).get('open_ports',[]))})
        except: pass
    return jsonify(sorted(saved, key=lambda x: x['timestamp'], reverse=True))

@app.route('/api/report/<scan_id>')
def get_report(scan_id):
    rp = REPORTS_DIR / f"{scan_id}.json"
    if rp.exists():
        return send_file(rp, as_attachment=True)
    return jsonify({'error': 'No encontrado'}), 404

@app.route('/api/report/<scan_id>/view')
def view_report(scan_id):
    if scan_id in scans:
        return jsonify(scans[scan_id])
    rp = REPORTS_DIR / f"{scan_id}.json"
    if rp.exists():
        with open(rp) as f: data = json.load(f)
        scans[scan_id] = data.get('scan_info', data)
        return jsonify(scans[scan_id])
    return jsonify({'error': 'No encontrado'}), 404

@app.route('/api/check_tools')
def check_tools():
    tools = ['nmap','nikto','gobuster','whatweb','smbclient','enum4linux','dnsenum','theHarvester','hydra']
    return jsonify({t: subprocess.run(f"which {t}", shell=True, capture_output=True).returncode == 0 for t in tools})

if __name__ == '__main__':
    print("VulnScan Pro v1.1 - http://127.0.0.1:5000")
    app.run(host='127.0.0.1', port=5000, debug=True)

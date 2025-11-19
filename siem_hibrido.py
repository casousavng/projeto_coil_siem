import scapy.all as scapy
from scapy.layers.inet import TCP, IP
import joblib
import pandas as pd
import numpy as np
from collections import defaultdict
import time
import warnings
import sys
import json
from datetime import datetime

LOG_FILE = "ataques.json"

def log_attack(tipo, origem, destino, detalhes):
    """Grava o ataque num ficheiro JSON para o Dashboard ler"""
    evento = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tipo_ataque": tipo,
        "origem": origem,
        "destino": destino,
        "detalhes": detalhes
    }
    try:
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(evento) + "\n")
    except Exception as e:
        print(f"Erro ao gravar log: {e}")

warnings.filterwarnings("ignore")

# --- CONFIGURAÇÕES ---
INTERFACE = "vmenet3" # interface de rede a monitorizar neste caso a VM
COOLDOWN = 2.0
PPS_LIMIT_SLOWLORIS = 5.0

# Cores
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
RESET = "\033[0m"
BOLD = "\033[1m"

print(f"{BOLD}=== SIEM FINAL: VERSÃO ANTI-RUÍDO ==={RESET}")

try:
    model_syn = joblib.load('modelo_syn_flood.pkl')
    model_slow = joblib.load('modelo_slowloris.pkl')
    print(f"{GREEN}[OK] Modelos carregados.{RESET}")
except:
    print(f"{RED}[ERRO] Faltam ficheiros .pkl{RESET}")
    sys.exit()

active_sessions = defaultdict(list)
last_alert = {}

def get_sid(pkt):
    return " <-> ".join(sorted([f"{pkt[IP].src}:{pkt[TCP].sport}", f"{pkt[IP].dst}:{pkt[TCP].dport}"]))

def extract_syn(pkt):
    flags = str(pkt[TCP].flags)
    return pd.DataFrame([{
        'flag_syn': 1 if 'S' in flags else 0,
        'flag_syn_ack': 1 if 'S' in flags and 'A' in flags else 0,
        'flag_ack': 1 if 'A' in flags else 0,
        'Length': len(pkt),
        'Time': float(pkt.time)
    }])

def calc_slow(session_data):
    times = sorted([x['time'] for x in session_data])
    lengths = [x['len'] for x in session_data]
    dur = times[-1] - times[0]
    if dur == 0: dur = 0.00001
    return pd.DataFrame([{
        'duracao_s': dur,
        'carga_util': sum(lengths) / dur,
        'intervalos_gr': np.diff(times).max() if len(times) > 1 else 0.0,
        'pps': len(session_data) / dur
    }])

def callback(pkt):
    if not pkt.haslayer(TCP) or not pkt.haslayer(IP): return
    
    t_now = time.time()
    src = pkt[IP].src
    # Obtém flags como string (ex: 'S', 'SA', 'FA', 'R')
    flags_str = str(pkt[TCP].flags)
    
    # =====================================================
    # 1. SYN FLOOD (Ataque de Entrada)
    # =====================================================
    # Se for APENAS SYN (sem ACK), é o início ou ataque flood
    if 'S' in flags_str and 'A' not in flags_str:
        try:
            if t_now - last_alert.get(src, 0) > COOLDOWN:
                pred = model_syn.predict(extract_syn(pkt))[0]
                if pred == 1:
                    print(f"{RED}{BOLD}[ATAQUE] SYN FLOOD de {src}{RESET}")
                    log_attack("SYN Flood", src, pkt[IP].dst, "Detetado por IA (Volumétrico)")
                    last_alert[src] = t_now
            return # Pára aqui. Não analisa mais nada.
        except: return

    # =====================================================
    # 2. FILTRO DE RUÍDO
    # =====================================================
    # Se for SYN+ACK ('SA') -> É o servidor a responder. Ignorar.
    # Se for RST ('R') -> É conexão a fechar ou recusada. Ignorar.
    # O Slowloris precisa de conexão ESTABELECIDA (ACK, PSH, FIN).
    if ('S' in flags_str and 'A' in flags_str) or 'R' in flags_str:
        return

    # =====================================================
    # 3. SLOWLORIS (Só pacotes de dados/manutenção)
    # =====================================================
    sid = get_sid(pkt)
    active_sessions[sid].append({'time': float(pkt.time), 'len': len(pkt)})
    
    if len(active_sessions[sid]) > 50: 
        active_sessions[sid] = active_sessions[sid][-50:]

    if len(active_sessions[sid]) >= 2:
        feats = calc_slow(active_sessions[sid])
        dur = feats['duracao_s'].values[0]
        pps = feats['pps'].values[0]
        carga = feats['carga_util'].values[0]

        if dur > 1.0:
            # Filtro extra de PPS alto (caso algum hping passe)
            if pps > PPS_LIMIT_SLOWLORIS:
                return 

            if t_now - last_alert.get(sid, 0) > COOLDOWN:
                try:
                    feats_model = feats.drop(columns=['pps'])
                    pred_ia = model_slow.predict(feats_model)[0]
                except: pred_ia = 0

                regra_manual = (dur > 2.0 and carga < 100 and pps < 2.0)

                if pred_ia == 1 or regra_manual:
                    detetor = "IA" if pred_ia == 1 else "Regra Manual"
                    print(f"{YELLOW}{BOLD}[ATAQUE SLOWLORIS] Detetado por {detetor}!{RESET}")
                    print(f"   -> Sessão: {sid}")
                    print(f"   -> PPS: {pps:.2f} | Duração: {dur:.2f}s")
                    print("-" * 40)
                    log_attack("Slowloris", sid.split(" <-> ")[0], sid.split(" <-> ")[1], f"Detetado por {detetor} | PPS: {pps:.2f}")
                    last_alert[sid] = t_now

print(f"[*] A escutar na interface {INTERFACE}...")
scapy.sniff(iface=INTERFACE, filter="tcp", prn=callback, store=0)
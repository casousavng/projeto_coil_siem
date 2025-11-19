import streamlit as st
import pandas as pd
import json
import os
import time
import subprocess
import signal
import matplotlib.pyplot as plt

# Configuração da Página
st.set_page_config(page_title="SIEM Command Center", page_icon="🛡️", layout="wide")

# --- CONSTANTES ---
LOG_FILE = "ataques.json"
MODEL_SYN = "modelo_syn_flood.pkl"
MODEL_SLOW = "modelo_slowloris.pkl" 
SCRIPT_TREINO = "train_models.py" # O script de treino (train_models.py)
SCRIPT_SIEM = "siem_hibrido.py" # O script final (siem_hibrido.py)
PID_FILE = "siem.pid" # Ficheiro para guardar o ID do processo

# --- FUNÇÕES DE CONTROLO DE PROCESSO ---

def is_siem_running():
    """Verifica se o SIEM está a correr lendo o PID e verificando o SO"""
    if os.path.exists(PID_FILE):
        try:
            with open(PID_FILE, "r") as f:
                pid = int(f.read().strip())
            os.kill(pid, 0)
            return True, pid
        except (OSError, ValueError):
            if os.path.exists(PID_FILE):
                os.remove(PID_FILE)
            return False, None
    return False, None

def start_siem():
    """Inicia o SIEM em background"""
    if not os.path.exists(SCRIPT_SIEM):
        st.error(f"Ficheiro {SCRIPT_SIEM} não encontrado!")
        return

    # Usamos sudo para dar permissões de root ao script (necessário para Scapy)
    command = ["sudo", "python3", SCRIPT_SIEM]
    
    with open(os.devnull, 'w') as devnull:
        proc = subprocess.Popen(command, stdout=devnull, stderr=devnull)
    
    with open(PID_FILE, "w") as f:
        f.write(str(proc.pid))
    
    st.toast("🚀 SIEM Iniciado com sucesso!", icon="✅")
    time.sleep(1)
    st.rerun()

def stop_siem():
    """Mata o processo do SIEM"""
    running, pid = is_siem_running()
    if running and pid:
        try:
            # Usamos sudo para garantir que temos permissão para parar o processo
            subprocess.run(["sudo", "kill", "-s", str(signal.SIGTERM), str(pid)])
            st.toast("🛑 SIEM Parado.", icon="⏹️")
        except Exception as e:
            st.error(f"Erro ao parar: {e}")
        
        if os.path.exists(PID_FILE):
            os.remove(PID_FILE)
        
        time.sleep(1)
        st.rerun()

# --- LAYOUT DO DASHBOARD ---

st.title("🛡️ SIEM Command Center")
st.markdown("Monitorização e Resposta a Ameaças Híbridas")
st.markdown("---")

# --- SIDEBAR (CONTROLO) ---
with st.sidebar:
    st.header("⚙️ Painel de Operações")
    
    # 1. Estado do SIEM
    st.subheader("Estado do Motor")
    running, pid = is_siem_running()
    
    if running:
        st.success(f"🟢 ONLINE (PID: {pid})")
        if st.button("🔴 Parar SIEM", width='stretch'):
            stop_siem()
    else:
        st.error("🔴 OFFLINE")
        if st.button("🟢 Iniciar SIEM", width='stretch'):
            start_siem()

    st.markdown("---")

    # 2. Estado dos Modelos
    st.subheader("Modelos IA")
    syn_exists = os.path.exists(MODEL_SYN)
    slow_exists = os.path.exists(MODEL_SLOW)
    
    col_s1, col_s2 = st.columns(2)
    with col_s1:
        if syn_exists: st.caption("✅ SYN Flood")
        else: st.caption("❌ SYN Flood")
    with col_s2:
        if slow_exists: st.caption("✅ Slowloris")
        else: st.caption("❌ Slowloris")
        
    if st.button("🔄 Retreinar Modelos", width='stretch'):
        if os.path.exists(SCRIPT_TREINO):
            with st.spinner('A treinar... (Isto pode demorar)'):
                subprocess.run(["python3", SCRIPT_TREINO], capture_output=True)
                st.success("Treino concluído!")
                st.rerun()
        else:
            st.error("Script de treino não encontrado.")

    st.markdown("---")
    if st.button("🗑️ Limpar Logs", width='stretch'):
        if os.path.exists(LOG_FILE):
            os.remove(LOG_FILE)
            st.success("Histórico limpo!")
            st.rerun()

# --- ÁREA PRINCIPAL ---

def load_data():
    if not os.path.exists(LOG_FILE):
        return pd.DataFrame(columns=["timestamp", "tipo_ataque", "origem", "destino", "detalhes"])
    
    data = []
    try:
        with open(LOG_FILE, "r") as f:
            for line in f:
                try: data.append(json.loads(line))
                except: continue
    except: pass
        
    if not data:
        return pd.DataFrame(columns=["timestamp", "tipo_ataque", "origem", "destino", "detalhes"])
        
    df = pd.DataFrame(data)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    return df.sort_values(by="timestamp", ascending=False)

# Container Dinâmico
placeholder = st.empty()

# Loop de atualização
while True:
    df = load_data()
    
    with placeholder.container():
        # KPIs
        col1, col2, col3 = st.columns(3)
        
        total = len(df)
        syn = len(df[df['tipo_ataque'] == "SYN Flood"])
        slow = len(df[df['tipo_ataque'] == "Slowloris"])
        
        col1.metric("Total de Incidentes", total)
        col2.metric("SYN Flood (Volumétrico)", syn, delta_color="off")
        col3.metric("Slowloris (Comportamental)", slow, delta_color="off")
        
        col_chart, col_table = st.columns([1, 2])
        
        with col_chart:
            st.subheader("Tipologia")
            if total > 0:
                fig, ax = plt.subplots(figsize=(5, 3))
                fig.patch.set_alpha(0)
                ax.patch.set_alpha(0)
                
                counts = df['tipo_ataque'].value_counts()
                colors = ['#ff4b4b' if x == 'SYN Flood' else '#ffa421' for x in counts.index]
                
                counts.plot(kind='bar', ax=ax, color=colors)
                plt.xticks(rotation=0)
                ax.spines['top'].set_visible(False)
                ax.spines['right'].set_visible(False)
                
                st.pyplot(fig)
                plt.close(fig)
            else:
                st.info("Sistema em escuta...")

        with col_table:
            st.subheader("📋 Live Feed")
            if total > 0:
                st.dataframe(
                    df[['timestamp', 'tipo_ataque', 'origem', 'detalhes']],
                    width='stretch',
                    hide_index=True,
                    height=300
                )
            else:
                st.write("Nenhum ataque detetado.")

        # --- [SECÇÃO Extra] ---
        st.markdown("---")
        st.subheader("Metodologia de Deteção")

        col_info1, col_info2 = st.columns(2)

        with col_info1:
            with st.expander("🔴 Detetor SYN Flood (IA Pura)"):
                st.markdown("""
                - **O que é:** Um ataque **volumétrico** que tenta esgotar os recursos do servidor inundando-o com pacotes `SYN` (pedidos de conexão).
                - **Como detetamos:** O motor SIEM interceta cada pacote `SYN` individualmente.
                - **Modelo Utilizado:** Cada pacote é analisado em tempo real pelo modelo `modelo_syn_flood.pkl`. O modelo decide "Ataque" ou "Normal" com base nas características do pacote (flags, tamanho), permitindo uma deteção mais asertiva.
                """)

        with col_info2:
            with st.expander("🟡 Detetor Slowloris (Híbrido)"):
                st.markdown("""
                - **O que é:** Um ataque **comportamental** (lento) que abre múltiplas conexões e as mantém ativas enviando dados mínimos, esgotando o *pool* de conexões do servidor.
                - **Como detetamos:** O SIEM monitoriza **sessões** ao longo do tempo. Calcula métricas como Duração, Pacotes por Segundo (PPS) e Carga Útil (Bytes/s).
                - **Modelo Utilizado:** Usamos uma abordagem **Híbrida**:
                    1.  **IA:** A sessão é primeiro analisada pelo `modelo_slowloris.pkl`.
                    2.  **Regra Manual:** Se a IA falhar, uma regra de segurança (Heurística) é ativada (ex: `Duração > 2s` e `Carga < 100 B/s`), garantindo a deteção.
                """)
        # --- [FIM DA NOVA SECÇÃO] ---


    # Verifica se o SIEM morreu inesperadamente para atualizar o botão
    if os.path.exists(PID_FILE):
        running, _ = is_siem_running()
        if not running:
            st.rerun()
            
    time.sleep(2)
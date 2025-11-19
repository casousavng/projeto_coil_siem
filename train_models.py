# -*- coding: utf-8 -*-
import pandas as pd
import numpy as np
import re
import os
import joblib  # Para salvar os modelos
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from imblearn.over_sampling import SMOTE

# ==============================================================================
# CONFIGURAÇÃO E CONSTANTES
# ==============================================================================
ARQUIVO_NORMAL = 'bases_dados/export_wireshark.csv' # deve conter tráfego normal
ARQUIVO_ATAQUE_SYN = 'bases_dados/hping3.csv' # dados de ataque SYN Flood
ARQUIVO_ATAQUE_SLOW = 'bases_dados/slowhttptest.csv' # dados de ataque Slowloris

print("=== INICIANDO TREINO DOS MODELOS SIEM ===")

# ==============================================================================
# 1. MODELO SYN FLOOD (Camada 4)
# ==============================================================================
print("\n[1/2] Processando dados para SYN Flood...")

if os.path.exists(ARQUIVO_NORMAL) and os.path.exists(ARQUIVO_ATAQUE_SYN):
    # --- Carregar Dados ---
    df_normal = pd.read_csv(ARQUIVO_NORMAL, encoding='latin1', sep=',')
    df_ataque = pd.read_csv(ARQUIVO_ATAQUE_SYN, encoding='latin1', sep=',')

    # --- Preparação Base Normal (Filtro TCP) ---
    df_normal = df_normal[df_normal['Protocol'] == 'TCP'].copy()
    df_normal['Attack'] = 0
    
    # --- Preparação Base Ataque ---
    df_ataque['Attack'] = 1

    # --- Função Auxiliar de Flags ---
    def extrair_flags(df):
        df['flag_syn'] = df['Info'].str.contains(r'\[SYN\]', case=False, na=False).astype(int)
        df['flag_syn_ack'] = df['Info'].str.contains(r'\[SYN, ACK\]', case=False, na=False).astype(int)
        df['flag_ack'] = df['Info'].str.contains(r'\[ACK\]', case=False, na=False).astype(int)
        return df

    df_normal = extrair_flags(df_normal)
    df_ataque = extrair_flags(df_ataque)

    # --- Juntar Bases ---
    df_final_syn = pd.concat([df_normal, df_ataque], ignore_index=True)

    # --- Limpeza ---
    # Garantir numéricos
    df_final_syn['Length'] = pd.to_numeric(df_final_syn['Length'], errors='coerce')
    df_final_syn['Time'] = pd.to_numeric(df_final_syn['Time'], errors='coerce')
    df_final_syn.dropna(subset=['Length', 'Time'], inplace=True)

    # --- DEFINIÇÃO DE FEATURES (CRÍTICO) ---
    # Removemos IP e Porta para o modelo não "viciar" em IPs específicos
    features_syn = ['flag_syn', 'flag_syn_ack', 'flag_ack', 'Length', 'Time']
    
    X = df_final_syn[features_syn]
    y = df_final_syn['Attack']

    # --- Balanceamento (SMOTE) e Treino ---
    print("      Aplicando SMOTE e treinando Árvore de Decisão...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=1)
    
    # Nota: O SMOTE às vezes é pesado em datasets grandes. 
    # Se demorar muito, podes comentar as linhas do SMOTE para teste.
    smote = SMOTE(random_state=1)
    X_resampled, y_resampled = smote.fit_resample(X_train, y_train)

    # Modelo escolhido: Árvore (rápida para tempo real)
    model_syn = DecisionTreeClassifier(max_depth=5, random_state=1)
    model_syn.fit(X_resampled, y_resampled)

    # --- Salvar Modelo ---
    joblib.dump(model_syn, 'modelo_syn_flood.pkl')
    print("      >> Sucesso: 'modelo_syn_flood.pkl' salvo.")

else:
    print(f"      ERRO: Arquivos {ARQUIVO_NORMAL} ou {ARQUIVO_ATAQUE_SYN} não encontrados.")


# ==============================================================================
# 2. MODELO SLOWLORIS (Camada 7 / Sessão)
# ==============================================================================
print("\n[2/2] Processando dados para Slowloris...")

if os.path.exists(ARQUIVO_NORMAL) and os.path.exists(ARQUIVO_ATAQUE_SLOW):
    # Carregar
    df_norm_slow = pd.read_csv(ARQUIVO_NORMAL, encoding='latin1', sep=',') # Reusamos o normal
    df_atk_slow = pd.read_csv(ARQUIVO_ATAQUE_SLOW, encoding='latin1', sep=',')

    df_norm_slow['label'] = 0
    df_atk_slow['label'] = 1

    df_conc3 = pd.concat([df_norm_slow, df_atk_slow], ignore_index=True)

    # --- Feature Engineering (Extração de IPs/Portas) ---
    print("      Processando sessões (isto pode demorar)...")

    def extrai_ip_ori_des(row):
        src = str(row['Source'])
        dst = str(row['Destination'])
        
        # Tenta pegar IP
        m_src = re.match(r'(?P<ip>\d+\.\d+\.\d+\.\d+)', src)
        m_dst = re.match(r'(?P<ip>\d+\.\d+\.\d+\.\d+)', dst)
        
        ori_ip = m_src.group('ip') if m_src else src
        des_ip = m_dst.group('ip') if m_dst else dst
        
        # Tenta pegar porta do Info se não estiver no Source (simplificado para performance)
        ori_port = '0'
        des_port = '0'
        
        # Se o formato for IP:Porta
        if ':' in src: ori_port = src.split(':')[-1]
        if ':' in dst: des_port = dst.split(':')[-1]
        
        return pd.Series([ori_ip, ori_port, des_ip, des_port])

    # Aplicar a extração
    df_cols = df_conc3.apply(extrai_ip_ori_des, axis=1)
    df_cols.columns = ['ori_ip','ori_port','des_ip','des_port']
    df_conc3 = pd.concat([df_conc3, df_cols], axis=1)

    # --- Criação de Sessões ---
    df_conc3['session_id'] = df_conc3.apply(
        lambda r: " <-> ".join(sorted([f"{r['ori_ip']}:{r['ori_port']}", f"{r['des_ip']}:{r['des_port']}"])), 
        axis=1
    )

    def calc_sessao(g):
        t = pd.to_numeric(g['Time'], errors='coerce').dropna().values
        t.sort()
        
        duracao = float(t[-1] - t[0]) if len(t) > 1 else 0.0
        intervalos = float(np.diff(t).max()) if len(t) > 1 else 0.0
        total_bytes = pd.to_numeric(g['Length'], errors='coerce').sum()
        carga_util = float(total_bytes / max(duracao, 1e-9))
        
        # Label (moda)
        lbl = g['label'].mode()[0] if not g['label'].mode().empty else 0
        
        return pd.Series({
            'duracao_s': duracao,
            'carga_util': carga_util,
            'intervalos_gr': intervalos,
            'label_sessao': lbl
        })

    # Agrupar
    sessions = df_conc3.groupby('session_id').apply(calc_sessao).reset_index()

    # --- Treino ---
    X_slow = sessions[['duracao_s', 'carga_util', 'intervalos_gr']]
    y_slow = sessions['label_sessao']

    print("      Treinando Árvore de Decisão (Slowloris)...")
    # Usando os hiperparâmetros que deram certo no notebook
    model_slow = DecisionTreeClassifier(max_depth=3, min_samples_leaf=3, random_state=1)
    model_slow.fit(X_slow, y_slow)

    # --- Salvar Modelo ---
    joblib.dump(model_slow, 'modelo_slowloris.pkl')
    print("      >> Sucesso: 'modelo_slowloris.pkl' salvo.")

else:
    print(f"      ERRO: Arquivos para Slowloris não encontrados.")

print("\n=== PROCESSO CONCLUÍDO ===")
print("Agora já pode usar os arquivos .pkl no script de detecção.")
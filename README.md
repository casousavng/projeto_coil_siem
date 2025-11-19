# SIEM Híbrido — Detecção de SYN Flood e Slowloris

Centro de comando simples (Streamlit) para treinar modelos e monitorizar tráfego TCP em tempo real com Scapy. O projeto deteta:

- SYN Flood (volumétrico, camada 4)
- Slowloris/Slow HTTP (comportamental, camada 7)

## Componentes

- `train_models.py`: treina e grava os modelos `modelo_syn_flood.pkl` e `modelo_slowloris.pkl` a partir dos CSVs em `bases_dados/`.
- `siem_hibrido.py`: sniffer em tempo real (Scapy) que usa os modelos para detetar ataques e regista eventos em `ataques.json`.
- `dashboard.py`: UI (Streamlit) para iniciar/parar o SIEM, retreinar modelos e visualizar incidentes em tempo real.

## Pré‑requisitos

- macOS (testado) — também funciona em Linux; Windows WSL recomendado se for Windows
- Python 3.10+ (recomendado)
- Permissões de root para captura de pacotes (vamos usar `sudo`)
- Interface de rede correta (edite a constante `INTERFACE` em `siem_hibrido.py`)

Dica (macOS): liste as interfaces para escolher a correta:

```zsh
ifconfig | grep -E "^[a-z0-9]+:|inet "
```

No código, ajuste por exemplo:

```python
# em siem_hibrido.py
INTERFACE = "en0"  # ou "vmenet3", etc.
```

## Instalação

1) Crie e ative um ambiente virtual

```zsh
python3 -m venv .venv
source .venv/bin/activate
```

2) Instale as dependências

```zsh
pip install -r requirements.txt
```

## Dados de treino

Coloque os ficheiros CSV em `bases_dados/` com estes nomes (já existentes no projeto):

- `export_wireshark.csv` — tráfego normal
- `hping3.csv` — tráfego de ataque SYN Flood
- `slowhttptest.csv` — tráfego de ataque Slowloris

Observação: `ping.csv` está incluído apenas como referência; não é usado no treino atual.

Este ficheiros podem ser obtidos realizando analises pelo Wireshark de redes "normais" e depois simulando ataques atraves de Hping3 e Slowloris capturando o trafego em momentos diferentes e exportando em .csv para treinar o modelo.

## Treinar modelos

Este passo cria/atualiza os ficheiros `*.pkl` na raiz do projeto.

```zsh
python3 train_models.py
```

Saídas esperadas:

- `modelo_syn_flood.pkl`
- `modelo_slowloris.pkl`

## Executar o dashboard (recomendado)

O dashboard permite iniciar/parar o sniffer, retreinar e ver os eventos ao vivo.

```zsh
sudo streamlit run dashboard.py
```

Notas importantes:

- O Streamlit será executado como root para permitir que o sniffer (`siem_hibrido.py`) também corra com permissões elevadas.
- Se o `sudo` não encontrar o Streamlit do seu virtualenv, use o caminho absoluto do binário ou preserve o ambiente:

```zsh
sudo -E $(which streamlit) run dashboard.py
# ou
sudo -E /caminho/para/o/projeto/.venv/bin/streamlit run dashboard.py
```

Funções do dashboard:

- Iniciar/Parar SIEM (executa/termina `siem_hibrido.py` em background e guarda o PID em `siem.pid`)
- Retreinar Modelos (corre `train_models.py`)
- Limpar Logs (apaga `ataques.json`)
- Visualização em tempo real dos incidentes

## Executar apenas o SIEM (opcional)

```zsh
sudo python3 siem_hibrido.py
```

Logs de incidentes: `ataques.json` (1 evento JSON por linha), usados pelo dashboard.

## Parâmetros e ajustes

- `siem_hibrido.py`
  - `INTERFACE`: interface de rede a escutar (ex.: `en0`, `en1`, `vmenet3`).
  - `COOLDOWN`: intervalo mínimo (s) entre alertas do mesmo origem/sessão.
  - `PPS_LIMIT_SLOWLORIS`: limite de pacotes/segundo acima do qual ignoramos como ruído para Slowloris.
- `dashboard.py`
  - `PID_FILE` (default `siem.pid`) e `LOG_FILE` (default `ataques.json`).
  - Botão “Retreinar Modelos” chama `train_models.py`.

## Estrutura do projeto

```
.
├── dashboard.py                 # UI Streamlit (Centro de Comando)
├── siem_hibrido.py              # Sniffer + classificação + logging
├── train_models.py              # Treino dos modelos a partir dos CSVs
├── requirements.txt             # Dependências Python
├── bases_dados/                 # CSVs de treino (ignorada pelo Git)
│   ├── export_wireshark.csv
│   ├── hping3.csv
│   ├── slowhttptest.csv
│   └── ping.csv
├── script_original/             # Notebook/rascunhos originais (ignorada pelo Git)
├── modelo_syn_flood.pkl         # (gerado) modelo treinado
├── modelo_slowloris.pkl         # (gerado) modelo treinado
├── ataques.json                 # (gerado) eventos em tempo real
└── siem.pid                     # (gerado) PID do processo do SIEM
```

## Solução de problemas (FAQ)

- “Interface não encontrada (sniff)”: verifique `INTERFACE` em `siem_hibrido.py` e teste com `ifconfig`.
- “Permissão negada / precisa de root”: execute com `sudo` como indicado.
- “Modelos .pkl em falta”: corra `python3 train_models.py` antes de iniciar o SIEM.
- “Streamlit não encontra pacotes sob sudo”: utilize `sudo -E $(which streamlit) ...` ou o caminho absoluto do `streamlit` da `.venv`.
- “Sem eventos no dashboard”: confirme que `ataques.json` está a ser atualizado e que a interface de rede tem tráfego TCP.
- “PID preso (não para)”: apague `siem.pid` manualmente e reinicie o dashboard.


# Infinite Heaven Plugin para PS4 (GoldHEN)

Plugin GoldHEN para carregar o mod Infinite Heaven no MGSV TPP (CUSA05610).

## Funcionalidades

- ✅ Soldados Rank S na base (ao capturar)
- ✅ Expedição 1 minuto
- ✅ Fabricação instantânea
- ✅ Munição infinita, supressor infinito
- ✅ GMP máximo
- ✅ Recursos infinitos
- ✅ Itens FOB offline
- 🔄 Carregamento do Infinite Heaven mod (em desenvolvimento)

## Requisitos

- PS4 FW 12.00 com GoldHEN 2.4+
- Metal Gear Solid V: The Definitive Experience (CUSA05610)
- OpenOrbis PS4 Toolchain (configurar no PC/Mac/Linux)
- GoldHEN Plugin SDK

## Setup do Ambiente de Build

### 1. Instalar o Toolchain

```bash
git clone https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain.git
cd OpenOrbis-PS4-Toolchain
chmod +x bin/linux/create-fself
```

### 2. Instalar o GoldHEN SDK

```bash
git clone https://github.com/GoldHEN/GoldHEN.git
cd GoldHEN
make
```

### 3. Instalar LLVM/Clang

**Linux:**
```bash
sudo apt install clang lld
```

**macOS:**
```bash
brew install llvm
```

### 4. Compilar o Plugin

```bash
export OO_PS4_TOOLCHAIN=/caminho/para/OpenOrbis-PS4-Toolchain
export GOLDHEN_SDK=/caminho/para/GoldHEN
make clean all
```

O arquivo compilado estará em `build/ih_loader.prx`.

## Instalação no PS4

1. Conecte no PS4 via FTP (`192.168.15.56:2121`, anônimo)
2. Copie `build/ih_loader.prx` para `/data/GoldHEN/plugins/`
3. Edite `/data/GoldHEN/plugins.ini`:
   ```ini
   [CUSA05610]
   /data/GoldHEN/plugins/ih_loader.prx
   ```
4. Copie os arquivos do Infinite Heaven para `/data/GoldHEN/patches/IH/`
5. Reinicie o PS4 (ou recarregue plugins via GoldHEN)
6. Abra o MGSV

## Para GitHub Codespaces

1. Abra este repositório no GitHub Codespaces
2. O devcontainer já vem com clang/llvm instalados
3. Clone os repositórios:
   ```bash
   git clone https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain.git ~/OpenOrbis-PS4-Toolchain
   git clone https://github.com/GoldHEN/GoldHEN.git ~/GoldHEN_SDK
   cd ~/GoldHEN_SDK && make
   ```
4. Compile:
   ```bash
   cd /workspaces/ih-ps4 && make
   ```

## JSON Cheats (funcionando)

Os cheats via JSON estão disponíveis em:
- `/data/GoldHEN/cheats/json/CUSA05610/`

Para adicionar novos cheats, edite o arquivo JSON na pasta de cheats do GoldHEN.

## Estrutura do Projeto

```
ih-ps4/
├── source/
│   └── main.c          # Código fonte do plugin
├── build/              # Artefatos de build
├── .devcontainer/      # Configuração do Codespace
├── Makefile            # Script de compilação
└── README.md           # Este arquivo
```

## Créditos

- OpenOrbis Team - Toolchain
- SiSTRo - GoldHEN
- GoldHEN Team - Plugin SDK
- Codex CLI - Build assistido

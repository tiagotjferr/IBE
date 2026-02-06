# IBE - iOS Backup Extractor (Forensic Edition)

**IBE** é uma ferramenta open-source desenvolvida em Python para extração e descriptografia forense de backups do iTunes (iOS). Projetada com foco em transparência e integridade de dados, a ferramenta suporta desde versões antigas até os backups mais recentes do iOS 17+.

## 🚀 Funcionalidades Principais

*   **Compatibilidade Ampla:** Suporte robusto para backups criptografados do iOS 10 ao iOS 17+.
*   **Transparência Forense:**
    *   Logs auditáveis com hash SHA-256 de artefatos críticos (ex: `Manifest.db`).
    *   Preservação de metadados originais (MAC times - Modified, Accessed, Created).
    *   Correção automática de timestamps "Mac Epoch" (evita o bug do ano 2057).
    *   Registro explícito da senha utilizada para descriptografia.
*   **Descriptografia Avançada:**
    *   Suporte a **Double Protection** (PBKDF2-SHA256 + SHA1) do iOS 10.2+.
    *   Múltiplas estratégias de *Key Unwrapping* (RFC 3394, RFC 3394 invertido, tratamento de padding).
    *   Heurística inteligente para recuperação de chaves em estruturas de metadados complexas (iOS 17).
*   **Performance:**
    *   Processamento em *streaming* para lidar com arquivos gigantes sem estourar a memória.
    *   Extração multithreaded (via interface responsiva).
*   **Interface Gráfica (GUI):** Interface amigável e limpa construída com Tkinter.

## 🛠️ Instalação

### Pré-requisitos
*   Python 3.8 ou superior.
*   Bibliotecas listadas em `requirements.txt`.

### Configuração do Ambiente

1.  Clone o repositório:
    ```bash
    git clone https://github.com/tiagotjferr/IBE.git
    cd IBE
    ```

2.  Instale as dependências:
    ```bash
    pip install -r requirements.txt
    ```

    *Dependência Crítica:* `pycryptodome` é essencial para as operações de criptografia AES e PBKDF2.

## 🖥️ Como Usar

1.  Execute o script principal:
    ```bash
    python ios_backup_extractor.py
    ```
    *(Ou utilize o `install_and_run.bat` no Windows para configuração automática)*

2.  Na interface gráfica:
    *   **Origem:** Selecione a pasta contendo o backup do iOS (geralmente uma pasta com nome hexadecimal longo).
    *   **Senha:** Insira a senha de backup (se criptografado). O campo é visível propositalmente para fins de registro visual.
    *   **Destino:** Escolha onde os arquivos extraídos serão salvos.
    *   Clique em **INICIAR EXTRAÇÃO**.

3.  **Logs:** Acompanhe o progresso na tela. Um arquivo de log detalhado será gerado na pasta de destino, contendo hashes e metadados para auditoria.

## 🔍 Detalhes Técnicos (Forensics)

*   **Keybag Unlocking:** O IBE implementa parser completo para arquivos Keybag TLV, suportando derivação de chaves PBKDF2 com alto número de iterações (ex: 10M rounds SHA256).
*   **Timestamps:** O software detecta automaticamente se um timestamp está em *Unix Epoch* (1970) ou *Mac Epoch* (2001) e aplica a correção necessária, garantindo que a data de modificação do arquivo extraído corresponda à realidade.
*   **Sanitização:** Caminhos de arquivos são sanitizados para serem compatíveis com o sistema de arquivos do Windows, substituindo caracteres inválidos (`:`, `?`, etc.) por `_`.

## 🤝 Contribuição

Contribuições são bem-vindas! Sinta-se à vontade para abrir *issues* ou enviar *pull requests*.

## 📜 Licença

Distribuído sob a licença MIT. Veja `LICENSE` para mais informações.

---
*Desenvolvido com foco em segurança e usabilidade.*

import os
import sys
import sqlite3
import plistlib
import hashlib
import csv
import threading
import queue
import logging
import struct
import re
import tempfile
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# --- Importação de Bibliotecas de Criptografia ---
# Tenta importar a biblioteca 'pycryptodome' para funções criptográficas.
# Caso não esteja instalada, o programa iniciará, mas falhará ao tentar descriptografar.
try:
    from Crypto.Cipher import AES
    from Crypto.Protocol.KDF import PBKDF2
    from Crypto.Hash import SHA256, SHA1
except ImportError:
    # Define como None para tratamento de erro posterior
    AES = None
    PBKDF2 = None
    SHA256 = None
    SHA1 = None

# --- Configurações Globais ---
# Tamanho do buffer para leitura e escrita de arquivos (1MB) para otimizar I/O.
BUFFER_SIZE = 1024 * 1024  
# Assinatura de cabeçalho padrão de arquivos SQLite
SQLITE_HEADER = b'SQLite format 3\x00'

class LogWriter:
    """
    Classe responsável pelo gerenciamento de logs do sistema.
    
    Funcionalidades:
    1. Gravação em arquivo físico para persistência e auditoria forense.
    2. Envio de mensagens para a interface gráfica (GUI) em tempo real via fila (Queue).
    3. Bufferização de mensagens caso o arquivo de log ainda não tenha sido definido.
    """
    def __init__(self, ui_queue: queue.Queue):
        self.ui_queue = ui_queue  # Fila para comunicação com a thread da interface gráfica
        self.log_path = None      # Caminho do arquivo de log (definido após iniciar a extração)
        self.file_handle = None   # Handle do arquivo aberto
        self.buffer = []          # Lista temporária para guardar logs antes da criação do arquivo

    def set_log_file(self, log_path: str):
        """
        Define o local do arquivo de log e grava todas as mensagens que estavam pendentes no buffer.
        Isso garante que nenhum log inicial seja perdido.
        """
        self.log_path = log_path
        try:
            # Abre o arquivo em modo 'append' (adicionar ao final) com codificação UTF-8
            self.file_handle = open(log_path, 'a', encoding='utf-8')
            
            # Escreve todas as mensagens acumuladas no buffer
            for timestamp, level, msg in self.buffer:
                self.file_handle.write(f"{timestamp} [{level}] {msg}\n")
            
            self.file_handle.flush() # Força a gravação em disco
            self.buffer = []         # Limpa o buffer de memória
        except Exception as e:
            print(f"Erro crítico ao criar arquivo de log: {e}")

    def write(self, message: str, level: str = "INFO", to_gui: bool = True):
        """
        Método central de registro de logs.
        
        Args:
            message: O texto da mensagem de log.
            level: Nível de severidade (INFO, WARN, ERROR, DEBUG).
            to_gui: Se True, envia também para a tela do usuário.
        """
        # Gera timestamps para o arquivo (data completa) e para a GUI (apenas hora)
        timestamp_log = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        timestamp_ui = datetime.now().strftime('%H:%M:%S')
        
        # Estratégia de Gravação:
        # Se o arquivo já estiver aberto, escreve diretamente.
        # Caso contrário, guarda na memória (buffer) para gravar depois.
        if self.file_handle:
            try:
                self.file_handle.write(f"{timestamp_log} [{level}] {message}\n")
                self.file_handle.flush()
            except: pass
        else:
            self.buffer.append((timestamp_log, level, message))
        
        # Envia para a Interface Gráfica se solicitado
        if to_gui:
            self.ui_queue.put(("log", f"[{timestamp_ui}] [{level}] {message}"))

    def close(self):
        """Fecha o arquivo de log de forma segura."""
        if self.file_handle:
            self.file_handle.close()
            self.file_handle = None

class Keybag:
    """
    Classe responsável por analisar e desbloquear o 'Keybag' (Bolsa de Chaves) do iOS.
    
    O Keybag contém as chaves de criptografia para diferentes classes de proteção (ex: arquivos do usuário,
    arquivos do sistema), protegidas pela senha de backup definida pelo usuário.
    
    Estrutura: O Keybag é armazenado em formato binário TLV (Tag-Length-Value).
    """
    def __init__(self, keybag_data: bytes):
        self.keybag_data = keybag_data
        self.class_keys = {}  # Dicionário para armazenar chaves desbloqueadas (ID da Classe -> Chave AES)
        self.attrs = self._parse_attrs(keybag_data) # Extrai metadados iniciais (Salt, Iterações, UUID)

    def _parse_attrs(self, data: bytes) -> dict:
        """
        Lê a estrutura binária TLV (Type-Length-Value) para extrair parâmetros de criptografia.
        
        Tags comuns:
        - SALT: Sal aleatório usado na derivação da chave.
        - ITER: Número de iterações do PBKDF2 (padrão antigo: 10.000).
        - DPSL: Sal para proteção dupla (iOS 10.2+).
        - DPIC: Iterações para proteção dupla.
        """
        attrs = {}
        i = 0
        while i < len(data):
            if i + 8 > len(data):
                break
            # Lê 4 bytes da TAG (ex: "SALT")
            tag = data[i:i+4].decode('ascii', errors='ignore')
            # Lê 4 bytes do Tamanho (Big Endian)
            length = struct.unpack('>I', data[i+4:i+8])[0]
            # Lê o Valor
            value = data[i+8:i+8+length]
            i += 8 + length
            
            # Helper para converter bytes em inteiros
            def parse_int(val):
                if len(val) == 4: return struct.unpack('>I', val)[0]
                if len(val) == 8: return struct.unpack('>Q', val)[0]
                return None

            if tag == 'TYPE':
                attrs['TYPE'] = parse_int(value)
            elif tag == 'SALT':
                attrs['SALT'] = value
            elif tag == 'ITER':
                attrs['ITER'] = parse_int(value) or 10000
            elif tag == 'UUID':
                attrs['UUID'] = value
            elif tag == 'VERS':
                attrs['VERS'] = parse_int(value)
            elif tag == 'DPSL':
                attrs['DPSL'] = value
            elif tag == 'DPIC':
                attrs['DPIC'] = parse_int(value)
            elif tag == 'CLAS':
                pass # Classes serão processadas no desbloqueio
        return attrs

    def unlock(self, password: str, logger=None):
        """
        Tenta derivar a 'Key Encryption Key' (KEK) usando a senha fornecida e desbloquear as chaves de classe.
        
        Suporta dois métodos de derivação:
        1. iOS 10.2+ (Double Protection): PBKDF2-SHA256 (com DPSL) seguido de PBKDF2-SHA1.
        2. Legado (iOS < 10): PBKDF2-SHA1 ou SHA256 direto.
        """
        if not AES:
            raise ImportError("Biblioteca pycryptodome não instalada.")

        salt = self.attrs.get('SALT')
        real_iter = self.attrs.get('ITER') or 10000
        dpsl = self.attrs.get('DPSL')
        dpic = self.attrs.get('DPIC')
        
        if logger:
            salt_hex = salt.hex() if salt else "None"
            dpsl_hex = dpsl.hex() if dpsl else "None"
            tags_found = list(self.attrs.keys())
            logger.write(f"Keybag Debug: Tags={tags_found}, ITER={real_iter}, DPIC={dpic}, SALT={salt_hex}, DPSL={dpsl_hex}", "DEBUG")
        
        if not salt:
            raise ValueError("SALT não encontrado no Keybag (estrutura inválida).")

        kek = None
        last_error = None

        # --- Estratégia 1: iOS 10.2+ Double Protection ---
        # Backups modernos usam duas rodadas de PBKDF2 para dificultar ataques de força bruta.
        # 1. PBKDF2-SHA256 com DPIC iterações e DPSL salt.
        # 2. PBKDF2-SHA1 com ITER iterações e SALT salt (usando o resultado do passo 1 como senha).
        if dpsl and dpic:
            try:
                if logger: logger.write(f"Iniciando Double Protection (iOS 10.2+): {dpic}x SHA256 -> {real_iter}x SHA1", "DEBUG")
                
                # Passo 1: Derivação preliminar (SHA256)
                step1_key = PBKDF2(password.encode('utf-8'), dpsl, dkLen=32, count=dpic, hmac_hash_module=SHA256)
                
                # Passo 2: Derivação final (SHA1)
                kek = PBKDF2(step1_key, salt, dkLen=32, count=real_iter, hmac_hash_module=SHA1)
                
                self._unlock_class_keys(kek, logger)
                if logger: logger.write(f"SUCESSO: Chave derivada com Double Protection. Classes: {list(self.class_keys.keys())}", "INFO")
                return
            except Exception as e:
                last_error = e
                if logger: logger.write(f"Falha Double Protection: {e}", "DEBUG")

        # --- Estratégia 2: Legado (iOS antigo) ---
        # Tenta derivar diretamente usando PBKDF2-SHA1 ou SHA256.
        # Tenta diferentes contagens de iterações comuns.
        iter_candidates = [real_iter, 10000, 10000000]
        iter_candidates = list(dict.fromkeys(iter_candidates)) # Remove duplicatas

        algorithms = [
            ("SHA1", SHA1),     # Padrão para backups antigos (iOS 9 e anteriores)
            ("SHA256", SHA256)  # Variação possível
        ]

        for algo_name, algo_module in algorithms:
            for iters in iter_candidates:
                try:
                    if logger: logger.write(f"Tentando Legado {algo_name} com {iters} iterações...", "DEBUG")
                    kek = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=iters, hmac_hash_module=algo_module)
                    self._unlock_class_keys(kek, logger)
                    if logger: logger.write(f"SUCESSO: Chave derivada com {algo_name} / {iters} iterações. Classes: {list(self.class_keys.keys())}", "INFO")
                    return 
                except Exception as e:
                    if not last_error: last_error = e
                    pass 

        # Se nenhuma estratégia funcionou, a senha está errada.
        raise ValueError(f"Senha incorreta ou método não suportado. Último erro: {last_error}")

    def _unlock_class_keys(self, kek: bytes, logger=None):
        """Percorre o Keybag para encontrar e desembrulhar chaves (suporta WRAP aninhado)."""
        self.class_keys = {} # Limpa tentativas anteriores
        self._parse_and_unlock(self.keybag_data, kek, logger)

        # Validação simples: se conseguimos desbloquear alguma chave, a senha provavelmente está correta
        if not self.class_keys:
            raise ValueError("Nenhuma chave desbloqueada (Integridade falhou ou nenhuma classe encontrada).")

    def _parse_and_unlock(self, data: bytes, kek: bytes, logger=None, current_class: int = None):
        """Processa recursivamente os TLVs para desbloquear chaves."""
        i = 0
        while i < len(data):
            if i + 8 > len(data): break
            tag = data[i:i+4].decode('ascii', errors='ignore')
            length = struct.unpack('>I', data[i+4:i+8])[0]
            value = data[i+8:i+8+length]
            i += 8 + length

            if tag == 'CLAS':
                # Atualiza a classe atual para as próximas chaves neste nível
                if len(value) == 4:
                    current_class = struct.unpack('>I', value)[0]
            
            elif tag == 'WRAP':
                # Estrutura aninhada: processa o conteúdo do WRAP recursivamente
                self._parse_and_unlock(value, kek, logger, current_class)
            
            elif tag == 'WPKY':
                # Wrapped Key encontrada
                if current_class is not None:
                    try:
                        unwrapped = self._aes_unwrap(kek, value, logger)
                        self.class_keys[current_class] = unwrapped
                        # if logger: logger.write(f"Chave classe {current_class} desbloqueada.", "DEBUG")
                    except Exception as e:
                        if logger: logger.write(f"Falha WPKY classe {current_class}: {e}", "DEBUG")
                        pass

    def get_class_key(self, class_id: int):
        """Obtém a chave da classe de proteção."""
        return self.class_keys.get(class_id)

    def _aes_unwrap(self, kek: bytes, wrapped_key: bytes, logger=None) -> bytes:
        """
        Desembrulha uma chave criptografada (WPKY) usando a KEK derivada.
        
        Implementa múltiplas estratégias para contornar variações entre versões do iOS (10 a 17+):
        1. RFC 3394 Padrão (Big Endian).
        2. RFC 3394 com XOR Invertido (bug/feature de algumas versões).
        3. Tratamento de Padding (remoção de 4 bytes extras).
        """
        
        # Tentativa 1: AES-GCM (Padrão moderno iOS 13+ para alguns campos)
        # O formato GCM geralmente não é usado diretamente no 'WPKY' antigo, 
        # mas em backups novos, se RFC3394 falhar, pode ser um blob opaco diferente.
        # No entanto, o padrão 'WPKY' é historicamente RFC 3394.
        
        last_error = None

        # Validação RFC 3394: O tamanho deve ser múltiplo de 8 bytes e pelo menos 24 bytes
        if len(wrapped_key) >= 24 and len(wrapped_key) % 8 == 0:
             # Estratégia A: Tenta RFC 3394 Clássico
             try:
                return self._rfc3394_unwrap(kek, wrapped_key, invert_xor=False)
             except Exception as e:
                last_error = e
            
             # Estratégia B: Tenta RFC 3394 com XOR Invertido (comum em certas builds)
             try:
                return self._rfc3394_unwrap(kek, wrapped_key, invert_xor=True)
             except Exception as e:
                last_error = e
             
             # Estratégia C: Tenta remover padding de 4 bytes (header incorreto)
             if len(wrapped_key) > 28 and (len(wrapped_key) - 4) % 8 == 0:
                 try:
                    return self._rfc3394_unwrap(kek, wrapped_key[4:], invert_xor=False)
                 except Exception as e:
                    last_error = e
                 
                 # Estratégia D: Tenta remover padding + XOR Invertido
                 try:
                    return self._rfc3394_unwrap(kek, wrapped_key[4:], invert_xor=True)
                 except Exception as e:
                    last_error = e
        else:
             last_error = ValueError(f"Tamanho inválido para RFC3394: {len(wrapped_key)}")

        if logger and last_error:
             # logger.write(f"AES Unwrap falhou: {last_error}", "DEBUG")
             pass

        raise ValueError(f"Falha no desembrulho da chave: {last_error}")

    def _rfc3394_unwrap(self, kek: bytes, wrapped_key: bytes, invert_xor: bool = False) -> bytes:
        """
        Implementação pura do algoritmo RFC 3394 (AES Key Wrap).
        
        O algoritmo funciona desembrulhando a chave em blocos de 64 bits,
        verificando um Valor de Integridade (IV) padrão (0xA6A6A6A6A6A6A6A6).
        """
        cipher = AES.new(kek, AES.MODE_ECB)
        n = len(wrapped_key) // 8 - 1
        r = [wrapped_key[i*8:(i+1)*8] for i in range(n+1)]
        a = r[0] # IV Inicial
        
        # 6 rodadas de desembrulho
        for j in range(5, -1, -1):
            for i in range(n, 0, -1):
                t = (n * j) + i # Contador de rodada
                
                # Unwrap logic:
                if invert_xor:
                    # Variante Invertida: Decrypt(A | R[i]) -> XOR result
                    b = cipher.decrypt(a + r[i])
                    a_int = int.from_bytes(b[:8], 'big') ^ t
                    a = a_int.to_bytes(8, 'big')
                    r[i] = b[8:]
                else:
                    # Standard: XOR A -> Decrypt((A^t) | R[i])
                    a_int = int.from_bytes(a, 'big') ^ t
                    a_t = a_int.to_bytes(8, 'big')
                    
                    b = cipher.decrypt(a_t + r[i])
                    a = b[:8]
                    r[i] = b[8:]
        
        # Validação de Integridade RFC 3394 (Deve ser A6A6A6A6A6A6A6A6)
        if a != b'\xa6\xa6\xa6\xa6\xa6\xa6\xa6\xa6':
             raise ValueError(f"Integridade RFC 3394 falhou. IV obtido: {a.hex()} (Invertido={invert_xor})")
        
        return b"".join(r[1:])


class BackupAnalyzer:
    """
    Controlador principal da lógica de extração.
    Responsável por:
    1. Validar a estrutura do backup (Manifest.plist, Manifest.db).
    2. Descriptografar o banco de dados de manifesto.
    3. Iterar sobre todos os arquivos e exportá-los para o disco.
    """
    def __init__(self, backup_dir: str, ui_queue: queue.Queue, logger: LogWriter):
        self.backup_dir = backup_dir
        self.ui_queue = ui_queue
        self.logger = logger
        self.manifest_plist_path = os.path.join(backup_dir, "Manifest.plist")
        self.manifest_db_path = os.path.join(backup_dir, "Manifest.db")
        self.manifest = None
        self.is_encrypted = False
        self.keybag = None
        self.total_files = 0
        self.exported = 0
        self.missing = 0
        self.skipped = 0

    def validate_structure(self):
        """Verifica se os arquivos essenciais do backup existem."""
        if not os.path.exists(self.manifest_plist_path):
            raise FileNotFoundError("Manifest.plist não encontrado no diretório selecionado.")
        if not os.path.exists(self.manifest_db_path):
            raise FileNotFoundError("Manifest.db não encontrado no diretório selecionado.")
        
        # Carrega o manifesto primeiro para verificar status de criptografia
        self.load_manifest()

        # Validação extra do cabeçalho SQLite
        with open(self.manifest_db_path, 'rb') as f:
            header = f.read(16)
            if header != SQLITE_HEADER:
                if self.is_encrypted:
                    self.logger.write(f"Manifest.db criptografado detectado (Header: {header.hex()}).", "INFO")
                    self.manifest_db_encrypted = True
                    # Não lançamos erro aqui, pois tentaremos descriptografar depois
                else:
                    self.logger.write(f"Header inválido encontrado: {header.hex()}", "ERROR")
                    raise ValueError("Manifest.db não é um banco de dados SQLite válido.")

    def load_manifest(self):
        """Lê o arquivo Manifest.plist para obter metadados globais e o Keybag."""
        if self.manifest: return # Já carregado

        try:
            with open(self.manifest_plist_path, 'rb') as f:
                self.manifest = plistlib.load(f)
        except Exception as e:
            raise ValueError(f"Erro ao ler Manifest.plist: {e}")

        self.is_encrypted = bool(self.manifest.get('IsEncrypted', False))
        if self.is_encrypted:
            keybag_data = self.manifest.get('BackupKeyBag')
            if not keybag_data:
                raise ValueError("Backup marcado como criptografado, mas Keybag não encontrado.")
            self.keybag = Keybag(keybag_data)

    def decrypt_manifest_db(self, password: str):
        """Tenta descriptografar o Manifest.db usando a senha."""
        if not self.manifest_db_encrypted:
            return

        self.logger.write("Tentando descriptografar Manifest.db...", "INFO")
        
        # --- Log Forense Detalhado (Solicitado pelo usuário) ---
        try:
            st = os.stat(self.manifest_db_path)
            # Timestamps
            ctime = datetime.fromtimestamp(st.st_ctime).strftime('%Y-%m-%d %H:%M:%S UTC')
            mtime = datetime.fromtimestamp(st.st_mtime).strftime('%Y-%m-%d %H:%M:%S UTC')
            atime = datetime.fromtimestamp(st.st_atime).strftime('%Y-%m-%d %H:%M:%S UTC')
            
            # SHA256 Checksum
            sha256_hash = hashlib.sha256()
            with open(self.manifest_db_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            checksum = sha256_hash.hexdigest()

            self.logger.write("=== REGISTRO FORENSE DE ARTEFATO ===", "INFO")
            self.logger.write(f"Arquivo Alvo: {os.path.basename(self.manifest_db_path)}", "INFO")
            self.logger.write(f"Caminho Absoluto: {os.path.abspath(self.manifest_db_path)}", "INFO")
            self.logger.write(f"Tamanho: {st.st_size} bytes", "INFO")
            self.logger.write(f"MAC Times: Criado={ctime}, Modificado={mtime}, Acessado={atime}", "INFO")
            self.logger.write(f"Hash SHA-256: {checksum}", "INFO")
            self.logger.write(f"Senha fornecida para descriptografia: {password}", "INFO")
            self.logger.write("====================================", "INFO")
        except Exception as e:
            self.logger.write(f"Falha ao gerar log forense do Manifest.db: {e}", "WARN")
        # --------------------------------------------------------

        # 1. Desbloquear Keybag
        self.unlock_with_password(password)

        # 2. Obter ManifestKey
        manifest_key_data = self.manifest.get('ManifestKey')
        if not manifest_key_data:
            # Tentar estratégia alternativa se ManifestKey não existir (raro em backups modernos)
            # Alguns backups usam a chave classe 3 ou 4 diretamente.
            self.logger.write("ManifestKey não encontrado. Tentando chaves de sistema padrão...", "WARN")
            # TODO: Implementar heurística se necessário
            raise ValueError("ManifestKey ausente no Manifest.plist.")

        # 3. Extrair Class ID e Wrapped Key
        # Formato: 4 bytes (Class ID LE) + Wrapped Key
        try:
            protection_class = struct.unpack('<I', manifest_key_data[:4])[0]
            wrapped_key = manifest_key_data[4:]
        except Exception:
             raise ValueError("Formato inválido do ManifestKey.")

        class_key = self.keybag.get_class_key(protection_class)
        if not class_key:
             raise ValueError(f"Chave da classe {protection_class} não desbloqueada.")

        # 4. Desembrulhar chave do arquivo
        try:
            file_key = self.keybag._aes_unwrap(class_key, wrapped_key, self.logger)
            file_key = file_key[:32]
        except Exception as e:
             raise ValueError(f"Falha ao desembrulhar chave do Manifest.db: {e}")

        # 5. Descriptografar para arquivo temporário (fora do backup_dir para não alterar origem)
        fd, temp_path = tempfile.mkstemp(prefix="Manifest_", suffix=".decrypted.db")
        os.close(fd) # Fecha o descritor de arquivo retornado pelo mkstemp
        
        try:
            self._decrypt_stream_to_file(self.manifest_db_path, temp_path, file_key)
        except Exception as e:
            if os.path.exists(temp_path): os.remove(temp_path)
            raise ValueError(f"Erro na descriptografia do arquivo: {e}")

        # 6. Validar o arquivo descriptografado
        with open(temp_path, 'rb') as f:
            header = f.read(16)
            if header != SQLITE_HEADER:
                self.logger.write(f"Falha: Header descriptografado inválido ({header.hex()})", "ERROR")
                raise ValueError("Senha incorreta ou falha na descriptografia do Manifest.db.")
        
        self.logger.write("Manifest.db descriptografado com sucesso.", "INFO")
        self.manifest_db_path = temp_path
        self.manifest_db_encrypted = False # Marcamos como resolvido

    def count_files(self):
        """Conta o total de arquivos no Manifest.db."""
        try:
            with sqlite3.connect(self.manifest_db_path) as conn:
                cur = conn.cursor()
                cur.execute("SELECT count(*) FROM Files")
                self.total_files = cur.fetchone()[0]
            return self.total_files
        except sqlite3.Error as e:
            raise ValueError(f"Erro ao consultar Manifest.db: {e}")

    def unlock_with_password(self, password: str):
        """Desbloqueia o Keybag com a senha do usuário."""
        if self.keybag:
            self.keybag.unlock(password, self.logger)

    def _sanitize_path(self, path: str) -> str:
        """Sanitiza caminhos para compatibilidade com Windows, removendo caracteres inválidos."""
        if not path: return ""
        # Normaliza separadores e divide componentes
        parts = path.replace('\\', '/').split('/')
        # Substitui caracteres proibidos (< > : " | ? *) por _
        # Também remove caracteres de controle (0-31)
        clean_parts = [re.sub(r'[<>:"|?*\x00-\x1f]', '_', p).strip() for p in parts]
        # Remove nomes de arquivos reservados do Windows (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
        # Adiciona underscore se for reservado
        reserved = {"CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"}
        clean_parts = [f"_{p}" if p.upper() in reserved else p for p in clean_parts]
        
        return os.path.join(*clean_parts)

    def export_all(self, dest_dir: str):
        """Exporta todos os arquivos do backup."""
        csv_path = os.path.join(dest_dir, "arquivos_exportados.csv")
        
        self.logger.write(f"Iniciando exportação. Analisando {self.total_files} arquivos...", "INFO")
        
        try:
            with sqlite3.connect(self.manifest_db_path) as conn, open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                writer.writerow(['caminho_relativo', 'md5', 'status'])
                
                cur = conn.cursor()
                # Seleciona apenas colunas necessárias para otimizar memória
                cur.execute("SELECT fileID, domain, relativePath, flags, file FROM Files")
                
                processed = 0
                last_ui_update = 0
                
                while True:
                    rows = cur.fetchmany(1000) # Lote menor para responsividade
                    if not rows: break
                    
                    for file_id, domain, rel_path, flags, blob in rows:
                        processed += 1
                        
                        # Atualiza UI a cada 100 arquivos ou se for o primeiro
                        if processed == 1 or processed - last_ui_update >= 100:
                            self.ui_queue.put(("progress", (processed, self.total_files, rel_path)))
                            last_ui_update = processed
                        
                        if not rel_path: 
                            self.skipped += 1
                            continue # Diretório raiz ou entrada inválida

                        # Constrói caminhos
                        # Sanitiza para evitar erros no Windows (ex: nomes com :)
                        clean_domain = self._sanitize_path(domain)
                        clean_rel_path = self._sanitize_path(rel_path)
                        
                        target_path = os.path.join(dest_dir, clean_domain, clean_rel_path)
                        
                        try:
                            os.makedirs(os.path.dirname(target_path), exist_ok=True)
                        except OSError as e:
                            # Log apenas em arquivo para não travar GUI em falhas massivas
                            self.logger.write(f"Erro ao criar diretório para {rel_path}: {e}", "ERROR", to_gui=False)
                            self.skipped += 1
                            continue

                        # Lógica de busca do arquivo de origem (Tentativa dupla: Pasta Hashed vs Raiz)
                        source_path = os.path.join(self.backup_dir, file_id[:2], file_id)
                        
                        if not os.path.exists(source_path):
                            # Tenta na raiz (backups antigos ou estrutura flat)
                            source_path_flat = os.path.join(self.backup_dir, file_id)
                            if os.path.exists(source_path_flat):
                                source_path = source_path_flat
                            else:
                                self.missing += 1
                                # Log em arquivo apenas, para performance
                                self.logger.write(f"Arquivo ausente: {rel_path} (ID: {file_id})", "WARN", to_gui=False)
                                writer.writerow([os.path.join(domain, rel_path), "", "AUSENTE"])
                                continue
                        
                        # Processa extração
                        try:
                            metadata = self._parse_file_blob(blob)
                            
                            md5 = ""
                            if self.is_encrypted:
                                md5 = self._decrypt_and_export(source_path, target_path, metadata)
                            else:
                                md5 = self._copy_and_hash(source_path, target_path)
                                
                            writer.writerow([os.path.join(domain, rel_path), md5, "OK"])
                            self.exported += 1
                            
                            # Restaura timestamps se possível
                            self._apply_timestamps(target_path, metadata)
                            
                        except Exception as e:
                            self.skipped += 1
                            # Envia os primeiros 5 erros para a GUI para diagnóstico
                            to_gui = self.skipped <= 5
                            self.logger.write(f"FALHA: {rel_path} - {e}", "ERROR", to_gui=to_gui)
                            writer.writerow([os.path.join(domain, rel_path), "", f"ERRO: {e}"])

            self.ui_queue.put(("progress", (self.total_files, self.total_files, "Concluído")))
            self.logger.write(f"Exportação concluída. Exportados: {self.exported}, Falhas: {self.skipped}, Ausentes: {self.missing}", "INFO")
            
        except Exception as e:
            raise RuntimeError(f"Falha crítica na exportação: {e}")

    def _parse_file_blob(self, blob: bytes):
        """
        Interpreta o BLOB binário armazenado no banco de dados SQLite.
        Este BLOB contém metadados do arquivo em formato 'Binary Plist'.
        
        Objetivo: Encontrar a chave de criptografia do arquivo ('EncryptionKey') e a classe de proteção.
        """
        if not blob: return {}
        try:
            # O blob é um bplist (Binary Property List) da Apple
            plist = plistlib.loads(blob)
            
            # Estrutura complexa do BPlist: usa tabela de objetos ($objects)
            # Precisamos navegar por referências UID para reconstruir os dados.
            if isinstance(plist, dict) and '$objects' in plist:
                objects = plist.get('$objects', [])
                metadata = {}
                
                # Função auxiliar para resolver referências UID
                def resolve(val):
                    seen = set()
                    while isinstance(val, plistlib.UID):
                        if val.data in seen: break # Evita loops infinitos
                        seen.add(val.data)
                        if 0 <= val.data < len(objects):
                            val = objects[val.data]
                        else:
                            break
                    return val

                # Varredura heurística nos objetos:
                # O formato exato pode variar entre versões do iOS, então procuramos por chaves conhecidas
                # em qualquer dicionário dentro da lista de objetos.
                candidate_keys = []
                
                for obj in objects:
                    if isinstance(obj, dict):
                        # Procura Classe de Proteção
                        if 'ProtectionClass' in obj and 'protection_class' not in metadata:
                            resolved = resolve(obj['ProtectionClass'])
                            if isinstance(resolved, int):
                                metadata['protection_class'] = resolved

                        # Procura Chave de Criptografia Nominal
                        if 'EncryptionKey' in obj and 'encryption_key' not in metadata:
                            resolved = resolve(obj['EncryptionKey'])
                            if isinstance(resolved, bytes):
                                metadata['encryption_key'] = resolved
                        
                        # Heurística para iOS 17+:
                        # Às vezes a chave não está sob o nome 'EncryptionKey'.
                        # Coletamos qualquer byte array com tamanho compatível (40 ou 44 bytes).
                        # RFC 3394 wrap de 256 bits = 40 bytes. Com prefixo de len = 44 bytes.
                        for v in obj.values():
                            val = resolve(v)
                            if isinstance(val, bytes) and len(val) in (40, 44):
                                candidate_keys.append(val)
                                
                        # Timestamps
                        if 'LastModified' in obj and 'last_modified' not in metadata:
                            metadata['last_modified'] = resolve(obj['LastModified'])
                            
                        if 'Birth' in obj and 'created' not in metadata:
                            metadata['created'] = resolve(obj['Birth'])

                # Fallback: Se achou classe protegida mas não a chave nominal, tenta usar candidato encontrado pela heurística
                if 'protection_class' in metadata and 'encryption_key' not in metadata:
                    if candidate_keys:
                        # Pega o primeiro candidato (arriscado, mas melhor que falhar silenciosamente)
                        metadata['encryption_key'] = candidate_keys[0]

                return metadata
            return {}
        except Exception:
            return {}

    def _decrypt_and_export(self, src: str, dst: str, metadata: dict) -> str:
        """
        Realiza a descriptografia de um único arquivo e grava no disco.
        Usa processamento em stream (blocos) para suportar arquivos gigantes sem estourar a RAM.
        """
        protection_class = metadata.get('protection_class', 1)
        enc_key = metadata.get('encryption_key')
        
        # Validação inicial: Se não tiver chave de arquivo, apenas copiamos
        if not enc_key:
             # Alerta se deveria ter chave mas não tem (exceto classe 0 que é 'sem proteção')
             if protection_class and protection_class != 0:
                 self.logger.write(f"ERRO CRÍTICO: Arquivo {src} tem Classe {protection_class} mas SEM CHAVE. Copiando encriptado.", "ERROR", to_gui=True)
             return self._copy_and_hash(src, dst)

        # 1. Obtém a chave da classe (KEK de Classe) do Keybag desbloqueado
        class_key = self.keybag.get_class_key(protection_class)
        if not class_key:
            # Fallback: Tenta usar a chave da Classe 0 (comum em arquivos de sistema)
            class_key = self.keybag.get_class_key(0)
            if not class_key:
                 raise ValueError(f"Chave da classe {protection_class} não disponível (e sem fallback).")

        # 2. Desembrulha a chave específica do arquivo
        try:
            file_key = self._unwrap_file_key(class_key, enc_key)
        except Exception as e:
            raise ValueError(f"Erro ao desembrulhar chave do arquivo: {e}")

        # 3. Descriptografa e grava (AES-CBC)
        return self._decrypt_stream_to_file(src, dst, file_key)

    def _unwrap_file_key(self, class_key: bytes, enc_key: bytes) -> bytes:
        """
        Remove a camada de proteção da chave do arquivo.
        A chave do arquivo vem criptografada pela chave da classe.
        """
        # A chave do arquivo geralmente vem com 4 bytes de comprimento no início (TLV)
        wrapped = enc_key
        if len(wrapped) > 4 and len(wrapped) % 8 != 0: 
            # Remove length prefix se existir e atrapalhar o alinhamento de 8 bytes
            wrapped = wrapped[4:]
        
        if len(wrapped) % 8 != 0:
            raise ValueError("Chave de arquivo inválida (tamanho incorreto para AES Wrap).")

        # Usa o mesmo algoritmo RFC 3394 do Keybag
        file_key = self.keybag._aes_unwrap(class_key, wrapped)
        return file_key[:32] # Retorna apenas os 32 bytes da chave AES-256

    def _decrypt_stream_to_file(self, src: str, dst: str, key: bytes) -> str:
        """
        Descriptografa arquivo fonte para destino em blocos (Streaming).
        Algoritmo: AES-256-CBC com IV Zerado (Padrão Apple para arquivos).
        """
        iv = b'\x00' * 16
        cipher = AES.new(key, AES.MODE_CBC, iv)
        md5 = hashlib.md5()
        
        # Buffer para gerenciar a remoção de padding PKCS7 no final
        last_chunk = b""
        
        with open(src, 'rb') as fin, open(dst, 'wb') as fout:
            while True:
                chunk = fin.read(BUFFER_SIZE)
                if not chunk: break
                
                decrypted_chunk = cipher.decrypt(chunk)
                
                # Se tínhamos um chunk anterior descriptografado pendente, escrevemos ele agora.
                # Seguramos sempre o último chunk para verificar o padding.
                if last_chunk:
                    md5.update(last_chunk)
                    fout.write(last_chunk)
                
                last_chunk = decrypted_chunk
            
            # Processa o último chunk para remover padding PKCS7
            if last_chunk:
                try:
                    # PKCS7: O valor do último byte indica quantos bytes remover do final
                    pad_len = last_chunk[-1]
                    if 0 < pad_len <= 16:
                        # Verifica integridade do padding (todos os bytes devem ser iguais a pad_len)
                        padding = last_chunk[-pad_len:]
                        if padding == bytes([pad_len] * pad_len):
                            last_chunk = last_chunk[:-pad_len]
                except:
                    pass # Se falhar a verificação, grava como está (pode ser arquivo binário que coincidiu)
                
                md5.update(last_chunk)
                fout.write(last_chunk)
            
        return md5.hexdigest()

    def _copy_and_hash(self, src: str, dst: str) -> str:
        """Copia arquivo simples calculando MD5."""
        md5 = hashlib.md5()
        with open(src, 'rb') as fin, open(dst, 'wb') as fout:
            while True:
                chunk = fin.read(BUFFER_SIZE)
                if not chunk: break
                md5.update(chunk)
                fout.write(chunk)
        return md5.hexdigest()

    def _apply_timestamps(self, path: str, metadata: dict):
        """
        Restaura as datas originais de modificação e acesso do arquivo extraído.
        
        Correção Crítica (Bug do ano 2057):
        O iOS mistura diferentes 'Epochs' (pontos de partida para contagem de tempo):
        - Unix Epoch: Segundos desde 1970-01-01 (Padrão Linux/Android/Web).
        - Mac Epoch: Segundos desde 2001-01-01 (Padrão Apple Cocoa/CoreData).
        
        Se interpretarmos um timestamp Mac como Unix, a data fica ~31 anos no futuro (ex: 2025 vira 2056/2057).
        """
        try:
            mtime = metadata.get('last_modified')
            
            if mtime:
                # Heurística de Detecção de Epoch:
                # Unix Epoch atual (2025) é aprox 1.7 bilhões.
                # Mac Epoch atual (2025) é aprox 0.7 bilhões.
                # Offset entre eles: 978307200 segundos (31 anos).
                
                # Se o valor for menor que 1.5 bilhão, é quase certamente Mac Epoch.
                # Então somamos o offset para converter para Unix Epoch (que o Python espera).
                if mtime < 1500000000:
                    mtime += 978307200
                
                # Aplica modificação e acesso no sistema de arquivos
                os.utime(path, (mtime, mtime))
                
        except Exception:
            pass

class App:
    """
    Interface Gráfica (GUI) principal construída com Tkinter.
    Gerencia a interação com usuário, coleta de senhas e exibição de progresso.
    """
    def __init__(self, root):
        self.root = root
        self.root.title("IBE - iOS Backup Extractor")
        self.root.geometry("900x700")
        
        # Variáveis de controle vinculadas aos widgets
        self.backup_dir = tk.StringVar()
        self.dest_dir = tk.StringVar()
        self.password = tk.StringVar()
        
        self.analyzer = None
        self.ui_queue = queue.Queue() # Fila thread-safe para receber updates da extração
        
        self._setup_ui()
        # Inicia loop de verificação da fila (a cada 100ms)
        self.root.after(100, self._process_queue)

    def _setup_ui(self):
        """Constrói o layout visual da aplicação."""
        # --- Menu Bar ---
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        
        help_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Ajuda", menu=help_menu)
        help_menu.add_command(label="Sobre", command=self._show_about)

        main_frame = ttk.Frame(self.root, padding="15")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # 1. Seleção de Backup
        grp_backup = ttk.LabelFrame(main_frame, text="1. Origem do Backup", padding="10")
        grp_backup.pack(fill=tk.X, pady=5)
        
        ttk.Entry(grp_backup, textvariable=self.backup_dir, width=80).pack(side=tk.LEFT, padx=5, expand=True, fill=tk.X)
        ttk.Button(grp_backup, text="Selecionar Backup", command=self._select_backup).pack(side=tk.LEFT)

        # 2. Senha (Transparência Forense: Campo visível sem máscara)
        self.grp_pwd = ttk.LabelFrame(main_frame, text="2. Criptografia", padding="10")
        self.grp_pwd.pack(fill=tk.X, pady=5)
        
        self.lbl_pwd_status = ttk.Label(self.grp_pwd, text="Status: Aguardando seleção...")
        self.lbl_pwd_status.pack(anchor="w")
        
        self.frame_pwd_input = ttk.Frame(self.grp_pwd)
        self.frame_pwd_input.pack(fill=tk.X, pady=5)
        ttk.Label(self.frame_pwd_input, text="Senha:").pack(side=tk.LEFT)
        # Campo de senha normal (sem show="*") para permitir conferência visual
        self.entry_pwd = ttk.Entry(self.frame_pwd_input, textvariable=self.password, width=30, state="disabled")
        self.entry_pwd.pack(side=tk.LEFT, padx=5)

        # 3. Destino
        grp_dest = ttk.LabelFrame(main_frame, text="3. Destino da Exportação", padding="10")
        grp_dest.pack(fill=tk.X, pady=5)
        
        ttk.Entry(grp_dest, textvariable=self.dest_dir, width=80).pack(side=tk.LEFT, padx=5, expand=True, fill=tk.X)
        ttk.Button(grp_dest, text="Selecionar Destino", command=self._select_dest).pack(side=tk.LEFT)

        # 4. Ações e Progresso
        grp_action = ttk.Frame(main_frame, padding="10")
        grp_action.pack(fill=tk.X, pady=5)
        
        self.btn_run = ttk.Button(grp_action, text="INICIAR EXTRAÇÃO", command=self._start_process, state="disabled")
        self.btn_run.pack(fill=tk.X, ipady=5)
        
        self.progress_var = tk.DoubleVar()
        self.progress = ttk.Progressbar(main_frame, variable=self.progress_var, maximum=100)
        self.progress.pack(fill=tk.X, pady=5)
        
        self.lbl_progress = ttk.Label(main_frame, text="Pronto.")
        self.lbl_progress.pack(anchor="w")

        # 5. Log Visual
        grp_log = ttk.LabelFrame(main_frame, text="Log de Operações", padding="10")
        grp_log.pack(fill=tk.BOTH, expand=True, pady=5)
        
        self.txt_log = tk.Text(grp_log, height=10, state="disabled", font=("Consolas", 9))
        self.txt_log.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        
        scroll = ttk.Scrollbar(grp_log, command=self.txt_log.yview)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.txt_log.config(yscrollcommand=scroll.set)

    def _show_about(self):
        """Exibe a janela de informações sobre o software."""
        msg = (
            "IBE - iOS Backup Extractor V. 1.0 beta\n"
            "Repositório em https://github.com/tiagotjferr/IBE"
        )
        messagebox.showinfo("Sobre", msg)

    def _log(self, msg):
        """Adiciona mensagem ao log visual da GUI."""
        self.txt_log.config(state="normal")
        self.txt_log.insert(tk.END, msg + "\n")
        self.txt_log.see(tk.END)
        self.txt_log.config(state="disabled")

    def _select_backup(self):
        path = filedialog.askdirectory()
        if not path: return
        self.backup_dir.set(path)
        
        # Setup Logger (inicialmente em memória)
        self.logger = LogWriter(self.ui_queue)
        self.analyzer = BackupAnalyzer(path, self.ui_queue, self.logger)
        
        try:
            self.analyzer.validate_structure()
            # Se o manifesto estiver criptografado, não conseguimos contar arquivos ainda
            if self.analyzer.manifest_db_encrypted:
                self._log("Manifest.db criptografado detectado.")
                self.lbl_pwd_status.config(text="Banco de dados de arquivos Manifest.db Criptografado. Senha Obrigatória.", foreground="red")
                self.entry_pwd.config(state="normal")
                self.entry_pwd.focus()
                self.btn_run.config(state="normal")
            else:
                count = self.analyzer.count_files()
                self._log(f"Backup carregado. Total de arquivos: {count}")
                
                if self.analyzer.is_encrypted:
                    self.lbl_pwd_status.config(text="Backup CRIPTOGRAFADO. Digite a senha.", foreground="red")
                    self.entry_pwd.config(state="normal")
                    self.entry_pwd.focus()
                else:
                    self.lbl_pwd_status.config(text="Backup NÃO CRIPTOGRAFADO.", foreground="green")
                    self.entry_pwd.config(state="disabled")
                
                self.btn_run.config(state="normal")
            
        except Exception as e:
            messagebox.showerror("Erro", str(e))
            self._log(f"Erro ao carregar backup: {e}")
            self.btn_run.config(state="disabled")

    def _select_dest(self):
        path = filedialog.askdirectory()
        if path: self.dest_dir.set(path)

    def _start_process(self):
        if not self.dest_dir.get():
            messagebox.showwarning("Atenção", "Selecione o diretório de destino.")
            return

        if self.analyzer.is_encrypted and not self.password.get():
            messagebox.showwarning("Atenção", "Senha necessária para backup criptografado.")
            return
            
        # Bloqueia UI
        self.btn_run.config(state="disabled")
        self.entry_pwd.config(state="disabled")

        # Configura arquivo de log no destino
        log_file = os.path.join(self.dest_dir.get(), f"extraction_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if self.logger:
            self.logger.set_log_file(log_file)
        
        # Thread de processamento
        threading.Thread(target=self._run_extraction, daemon=True).start()

    def _run_extraction(self):
        try:
            if self.analyzer.is_encrypted:
                self.ui_queue.put(("log", "Validando senha e derivando chaves..."))
                try:
                    password = self.password.get()
                    self.analyzer.unlock_with_password(password)
                    
                    # Se o manifesto estava criptografado, agora descriptografamos e contamos
                    if self.analyzer.manifest_db_encrypted:
                        self.ui_queue.put(("log", "Descriptografando Manifest.db..."))
                        self.analyzer.decrypt_manifest_db(password)
                        count = self.analyzer.count_files()
                        self.ui_queue.put(("log", f"Manifesto aberto. Total: {count}"))
                    
                    self.ui_queue.put(("log", "Senha correta. Chaves desbloqueadas."))
                except Exception as e:
                    self.ui_queue.put(("error", f"Falha na autenticação: {e}"))
                    return

            self.ui_queue.put(("log", f"Iniciando exportação para: {self.dest_dir.get()}"))
            self.analyzer.export_all(self.dest_dir.get())
            
            summary = (f"Finalizado.\n"
                       f"Total: {self.analyzer.total_files}\n"
                       f"Exportados: {self.analyzer.exported}\n"
                       f"Ausentes: {self.analyzer.missing}\n"
                       f"Ignorados/Erro: {self.analyzer.skipped}")
            self.ui_queue.put(("info", summary))
            
        except Exception as e:
            self.ui_queue.put(("error", f"Erro fatal: {e}"))
        finally:
            self.ui_queue.put(("done", None))

    def _process_queue(self):
        try:
            # Processa até 50 mensagens por vez para não bloquear a UI
            for _ in range(50):
                msg_type, data = self.ui_queue.get_nowait()
                
                if msg_type == "log":
                    self._log(data)
                elif msg_type == "progress":
                    processed, total, current = data
                    pct = (processed / total) * 100 if total else 0
                    self.progress_var.set(pct)
                    self.lbl_progress.config(text=f"{processed}/{total} - {current[:50]}")
                    # Força atualização da UI em operações longas
                    self.root.update_idletasks()
                elif msg_type == "error":
                    messagebox.showerror("Erro", data)
                    self._log(f"ERRO: {data}")
                elif msg_type == "info":
                    messagebox.showinfo("Sucesso", data)
                    self._log(data)
                elif msg_type == "done":
                    self.btn_run.config(state="normal")
                    if self.analyzer.is_encrypted:
                        self.entry_pwd.config(state="normal")
        except queue.Empty:
            pass
        finally:
            self.root.after(50, self._process_queue) # Verifica mais frequentemente (50ms)

if __name__ == "__main__":
    root = tk.Tk()
    app = App(root)
    root.mainloop()

import os
import sys
import struct
import plistlib
import binascii
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256, SHA1

def parse_int(val):
    if len(val) == 4: return struct.unpack('>I', val)[0]
    if len(val) == 8: return struct.unpack('>Q', val)[0]
    return None

def unwrap_rfc3394(kek, wrapped, invert_xor=False):
    cipher = AES.new(kek, AES.MODE_ECB)
    n = len(wrapped) // 8 - 1
    r = [wrapped[i*8:(i+1)*8] for i in range(n+1)]
    a = r[0]
    
    for j in range(5, -1, -1):
        for i in range(n, 0, -1):
            t = (n * j) + i
            
            if invert_xor:
                # Implementação "incorreta" (XOR depois) - usada por algumas libs antigas
                b = cipher.decrypt(a + r[i])
                a_int = int.from_bytes(b[:8], 'big') ^ t
                a = a_int.to_bytes(8, 'big')
                r[i] = b[8:]
            else:
                # Implementação correta (XOR antes)
                a_int = int.from_bytes(a, 'big') ^ t
                a_t = a_int.to_bytes(8, 'big')
                b = cipher.decrypt(a_t + r[i])
                a = b[:8]
                r[i] = b[8:]
                
    if a == b'\xa6\xa6\xa6\xa6\xa6\xa6\xa6\xa6':
        return True, b"".join(r[1:])
    return False, a

def try_decrypt(manifest_path, password):
    print(f"Lendo: {manifest_path}")
    with open(manifest_path, 'rb') as f:
        manifest = plistlib.load(f)
    
    kb_data = manifest.get('BackupKeyBag')
    if not kb_data:
        print("ERRO: BackupKeyBag não encontrado.")
        return

    # Parse Keybag attrs
    attrs = {}
    i = 0
    while i < len(kb_data):
        if i + 8 > len(kb_data): break
        tag = kb_data[i:i+4].decode('ascii', errors='ignore')
        length = struct.unpack('>I', kb_data[i+4:i+8])[0]
        val = kb_data[i+8:i+8+length]
        i += 8 + length
        
        if tag in ['TYPE', 'ITER', 'VERS', 'DPIC']:
            attrs[tag] = parse_int(val)
        elif tag in ['SALT', 'DPSL']:
            attrs[tag] = val
            
    print(f"Keybag Attrs: {attrs}")
    salt = attrs.get('SALT')
    if not salt:
        print("ERRO: SALT ausente.")
        return

    # Coletar WPKYs para teste
    wpkys = []
    def collect_wpky(data):
        k = 0
        while k < len(data):
            if k + 8 > len(data): break
            tag = data[k:k+4].decode('ascii', errors='ignore')
            length = struct.unpack('>I', data[k+4:k+8])[0]
            val = data[k+8:k+8+length]
            k += 8 + length
            
            if tag == 'WPKY':
                wpkys.append(val)
            elif tag == 'WRAP':
                collect_wpky(val)
    
    collect_wpky(kb_data)
    print(f"Encontrados {len(wpkys)} WPKYs para teste.")
    if not wpkys:
        print("Nenhum WPKY encontrado!")
        return
        
    target_wpky = wpkys[0] # Testa com o primeiro
    print(f"Testando WPKY[0] (len={len(target_wpky)}): {binascii.hexlify(target_wpky).decode()}")
    
    if len(target_wpky) % 8 != 0:
        print(f"ALERTA: Tamanho do WPKY ({len(target_wpky)}) não é múltiplo de 8. Pode não ser RFC 3394!")
    
    if len(target_wpky) < 24:
        print(f"ALERTA: Tamanho do WPKY ({len(target_wpky)}) muito pequeno para RFC 3394 (min 24 bytes).")

    # Estratégias
    dpsl = attrs.get('DPSL')
    dpic = attrs.get('DPIC')
    real_iter = attrs.get('ITER') or 10000

    # 1. Double Protection (iOS 13+)
    if dpsl and dpic:
        print(f"\n--- Testando Double Protection (iOS 13+): {dpic}x SHA256 -> {real_iter}x SHA1 ---")
        try:
            step1 = PBKDF2(password.encode('utf-8'), dpsl, dkLen=32, count=dpic, hmac_hash_module=SHA256)
            kek = PBKDF2(step1, salt, dkLen=32, count=real_iter, hmac_hash_module=SHA1)
            print(f"KEK gerada (DP): {binascii.hexlify(kek[:8]).decode()}...")
            
            # Tenta unwraps
            if try_unwraps(kek, target_wpky): return

        except Exception as e:
            print(f"Erro Double Protection: {e}")

    # 2. Legado
    algos = [('SHA1', SHA1), ('SHA256', SHA256)]
    iters_list = [real_iter, 10000, 10000000]
    iters_list = sorted(list(set(iters_list)))
    
    for algo_name, algo_cls in algos:
        for iters in iters_list:
            print(f"\n--- Testando Legado {algo_name} com {iters} iterações ---")
            try:
                kek = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=iters, hmac_hash_module=algo_cls)
                print(f"KEK gerada: {binascii.hexlify(kek[:8]).decode()}...")
                
                if try_unwraps(kek, target_wpky): return

            except Exception as e:
                print(f"Erro na tentativa: {e}")

def try_unwraps(kek, target_wpky):
    # Tenta unwrap normal
    ok, res = unwrap_rfc3394(kek, target_wpky, invert_xor=False)
    if ok:
        print("!!! SUCESSO (Standard RFC3394) !!!")
        return True
    else:
        print(f"Falha Standard (IV={binascii.hexlify(res).decode()})")
        
    # Tenta unwrap invertido
    ok, res = unwrap_rfc3394(kek, target_wpky, invert_xor=True)
    if ok:
        print("!!! SUCESSO (Inverted XOR) !!!")
        return True
    else:
        print(f"Falha Inverted (IV={binascii.hexlify(res).decode()})")
        
    # Tenta offset de 4 bytes (padding removal)
    if len(target_wpky) > 28:
            ok, res = unwrap_rfc3394(kek, target_wpky[4:], invert_xor=False)
            if ok:
                print("!!! SUCESSO (Padding Removed) !!!")
                return True
            
            # Tenta offset de 4 bytes + Inverted XOR
            ok, res = unwrap_rfc3394(kek, target_wpky[4:], invert_xor=True)
            if ok:
                print("!!! SUCESSO (Padding Removed + Inverted XOR) !!!")
                return True
    return False

if __name__ == "__main__":
    folder = input("Cole o caminho da pasta do backup: ").strip().strip('"')
    pwd = input("Digite a senha: ").strip()
    manifest = os.path.join(folder, "Manifest.plist")
    if os.path.exists(manifest):
        try_decrypt(manifest, pwd)
    else:
        print("Manifest.plist não encontrado.")

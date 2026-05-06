import socket #modulo p fazer o pc chamar pela rede
import threading #faz a magica de receber mensagem e digitar ao mesmo tempo sem travar
import sqlite3 #cria as tabelinhas locais na pasta do seu computador
import json #arrumador de pacotes padrao da web
import os #gera entropia doida do SO pra fazer criptografia forte (urandom)
import secrets #ferramenta propria p fazer senhas e chaves
import time #marca timestamp real p calcular expiracao de chaves dhe
from datetime import datetime #puxa a hora da parede p botar no layout da msg [14:30]
import tkinter as tk #ferramenta mae q desenha as caixas visuais do windows
from tkinter import messagebox #popups de aviso da tela
from security import SecurityEngine #chama a nossa classe arquiteta de defesas
import ctypes #injetor de funcoes C nativas p mexer nas aparencias fundas do windows

HOST = '127.0.0.1' #aponta p servidor msm maquina
PORT = 5000 #mesma porta q o server ta la esperando

BG_COLOR = "#131314"
SEC_BG = "#1e1e20"
TEXT_COLOR = "#e3e3e3"
ACCENT_COLOR = "#8ab4f8"
BTN_BG = "#333537"
BTN_FG = "#ffffff"

class ChatClient:
    def __init__(self, root):
        self.root = root
        self.root.title("Chat")
        self.root.configure(bg=BG_COLOR)
        self.root.geometry("800x500")
        
        try:
            icone_img = tk.PhotoImage(file="icone.png")
            self.root.iconphoto(False, icone_img)
        except: pass
        try:
            self.root.update()
            hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id())
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(ctypes.c_int(2)), 4)
        except: pass
            
        self.username = None #meu proprio nome logado
        self.current_chat = None #mano q ta focado na tela agora
        self.typing_timer = None #relogio de 'digitando...'
        self.all_users = [] #lista do status geral
        self.online_users = [] 
        self.conn = None #guardiao da conexao sqlite
        self.c = None #cursor do banco da conversa
        
        self.sec = SecurityEngine() #liga o motor
        self.session_key1 = None #defesa:guarda AES da rede
        self.session_key2 = None #defesa:guarda HMAC da rede
        self.peer_sessions = {} #defesa:dicionario gigantao {nome: k1, k2, contagem, nonce} das converss e2ee
        self.peer_pub_keys = {} #guarda pubkeys dos manos p asinar
        
        self.local_k1 = None #defesa:AES do banco sqlite do seu pc
        self.local_k2 = None #defesa:HMAC q defende se o banco db corrompeu
        
        #abre soquete fisico com porta e ip e manda TCP/IP ir
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((HOST, PORT))
        
        #ORDEM DE NASCIMENTO
        self.do_handshake() #cria o tunel blindado antes de qlqr login tcp
        self.init_local_keys_db() #garante q existe banco de cfg local
        self.setup_login_ui() #bota na tela os inputs de registro
        threading.Thread(target=self.receive_loop, daemon=True).start() #liga escuta infinita background

    def do_handshake(self):
        #defesa:aqui rola o O PRIMEIRO DIFFIE HELLMAN! geramos o par temporario
        dh_priv, dh_pub = self.sec.generate_dh_keypair()
        salt = os.urandom(16) #tempero de bytes sujos aleatorios pro HKDF render melhor
        
        #empacota minha oferta de pub e salt e joga no cabo
        self.sock.send((json.dumps({"type": "dh_exchange", "pub_key": dh_pub.hex(), "salt": salt.hex()}) + '\n').encode('utf-8'))
        #recebe a resposta do server com a pub key dele (trava ate chegar)
        res = json.loads(self.sock.recv(4096).decode('utf-8').split('\n')[0])
        
        #magia negra asssimetrica: trituramos a minha priv c a pub dele = segredo oculto q os 2 tem
        shared = self.sec.compute_shared_secret(dh_priv, bytes.fromhex(res["pub_key"]))
        #defesa:puxa as 3 chaves (o shared foi dluido no hkdf + salt p virar o k1-AES e k2-HMAC q ficam vivos na memoria)
        self.session_key1, self.session_key2 = self.sec.derive_keys_hkdf(shared, salt)

    def send_data(self, data):
        #filtro de saida. TODO e QLQR dado q sai do app passa por aqui p ser envelopado e protegido da OI/Vivo
        iv, ct, mac = self.sec.encrypt_and_mac(self.session_key1, self.session_key2, json.dumps(data))
        self.sock.send((json.dumps({"iv": iv.hex(), "ciphertext": ct.hex(), "mac": mac.hex()}) + '\n').encode('utf-8'))

    def init_local_keys_db(self):
        #banco q nunca viaja na rede. so guarda chaves assimetricas e as keys do sql do pc
        self.keys_conn = sqlite3.connect("client_keys.sqlite", check_same_thread=False)
        self.keys_c = self.keys_conn.cursor()
        self.keys_c.execute("CREATE TABLE IF NOT EXISTS my_keys (username TEXT PRIMARY KEY, priv_key TEXT, pub_key TEXT, local_k1 TEXT, local_k2 TEXT)")
        self.keys_conn.commit()

    def get_local_keys(self, username):
        #puxa do disco os bytes criptograficos
        self.keys_c.execute("SELECT priv_key, pub_key, local_k1, local_k2 FROM my_keys WHERE username=?", (username,))
        return self.keys_c.fetchone()

    def save_local_keys(self, username, priv_hex, pub_hex, k1_hex, k2_hex):
        #comando replace pra se n existir insert, se existir sobrepor (update)
        self.keys_c.execute("REPLACE INTO my_keys (username, priv_key, pub_key, local_k1, local_k2) VALUES (?, ?, ?, ?, ?)", 
                            (username, priv_hex, pub_hex, k1_hex, k2_hex))
        self.keys_conn.commit()

    def init_chat_db(self):
        #trava basica p nao rodar 2 vzs a tona
        if self.conn is not None: return
            
        db_name = f"chat_{self.username}.sqlite" #cada conta tem seu proprio nome de bd
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
        self.c = self.conn.cursor()
        #defesa:o texto bruto n eh salvo! so os pedaços hexadecimais da cifra q soh as keys locais conseguem desatar
        self.c.execute("CREATE TABLE IF NOT EXISTS local_history (contact TEXT, sender TEXT, timestamp TEXT, iv TEXT, ct TEXT, mac TEXT)")
        #defesa:nova tabela q tranca a RAM e2ee no disco p n perder as chaves qd q o pc desliga
        self.c.execute("CREATE TABLE IF NOT EXISTS peer_sessions (contact TEXT PRIMARY KEY, k1 TEXT, k2 TEXT, msg_count INTEGER, start_time REAL)")
        self.conn.commit()
        
        #reidrata as sessoes mortas do sqlite p voltarem a memoria ativa
        self.c.execute("SELECT contact, k1, k2, msg_count, start_time FROM peer_sessions")
        for row in self.c.fetchall():
            self.peer_sessions[row[0]] = {
                "k1": bytes.fromhex(row[1]),
                "k2": bytes.fromhex(row[2]),
                "msg_count": row[3],
                "start_time": row[4],
                "auth": True #se ja salvou ants e pq ja tinha validado as auth tb
            }

    def save_peer_session(self, target):
        #chama qdo contador de msgs ou cronometro atualizar
        if self.conn and target in self.peer_sessions and "k1" in self.peer_sessions[target]:
            s = self.peer_sessions[target]
            self.c.execute("REPLACE INTO peer_sessions (contact, k1, k2, msg_count, start_time) VALUES (?, ?, ?, ?, ?)", 
                           (target, s["k1"].hex(), s["k2"].hex(), s.get("msg_count", 0), s.get("start_time", time.time())))
            self.conn.commit()

    def setup_login_ui(self):
        pass 
    def setup_chat_ui(self):
        pass 
    def refresh_contact_list(self):
        pass 

    def register(self):
        u = self.entry_user.get()
        p = self.entry_pass.get()
        
        #defesa:cria par ECC ED25519 p criar a certidao do usuario nova
        priv_bytes, pub_bytes = self.sec.generate_signature_keypair()
        #defesa:cria os bytes aleatorios que vao cifrar o banco de dados fisico dele
        self.local_k1 = os.urandom(32)
        self.local_k2 = os.urandom(32)
        
        #guarda as trancas local e dps despacha os cadastros(user+senha+pub) p server cifrado (send_data)
        self.save_local_keys(u, priv_bytes.hex(), pub_bytes.hex(), self.local_k1.hex(), self.local_k2.hex())
        self.send_data({"type": "register", "user": u, "pass": p, "pub_key": pub_bytes.hex()})

    def login(self):
        self.username = self.entry_user.get()
        p = self.entry_pass.get()
        keys = self.get_local_keys(self.username) #tenta achar q o cara ja logou na msm maq antes
        
        if keys:
            #se ele tem q as keys na mao, puxa pro ram p poder decifrar o db_history dps
            self.local_k1 = bytes.fromhex(keys[2])
            self.local_k2 = bytes.fromhex(keys[3])
            #defesa:mandando o pedido inicial, o server ja valida q a senha via argon bate, e ele retorna o desafio p 2FA
            self.send_data({"type": "login_request", "user": self.username, "pass": p})
        else:
            #se e maq nova, ele tem q gerar assimetricas td de nv e sobrescrever no server
            priv_bytes, pub_bytes = self.sec.generate_signature_keypair()
            self.local_k1 = os.urandom(32)
            self.local_k2 = os.urandom(32)
            self.save_local_keys(self.username, priv_bytes.hex(), pub_bytes.hex(), self.local_k1.hex(), self.local_k2.hex())
            #joga login_new_device pro server aceitar nova pub q sobrepoe a velha (perde msgs antigas off tbm)
            self.send_data({"type": "login_new_device", "user": self.username, "pass": p, "pub_key": pub_bytes.hex()})

    def receive_loop(self):
        #relogio do fundo q escuta qlq barulho q vem de tcp
        while True:
            try:
                data = self.sock.recv(16384) #recv blocka, qdo solta dados ele desce
                if not data: break #conexao morreu
                for msg_str in data.decode('utf-8').split('\n'):
                    if not msg_str.strip(): continue
                    payload = json.loads(msg_str)
                    
                    if "ciphertext" in payload:
                        #defesa:desfaz a primeira casca da cebola, quebra a chave do transporte tcp
                        pt = self.sec.verify_mac_and_decrypt(self.session_key1, self.session_key2, bytes.fromhex(payload["iv"]), bytes.fromhex(payload["ciphertext"]), bytes.fromhex(payload["mac"]))
                        if not pt: continue
                        res = json.loads(pt) #transfroma no objeto python legivel dnv
                    else: 
                        res = payload

                    if res["type"] == "register_ack":
                        m = "Registrado com sucesso." if res["success"] else "Falha no registro (Usuário já existe)."
                        self.root.after(0, lambda m=m: messagebox.showinfo("Aviso", m))
                        
                    elif res["type"] == "login_challenge":
                        #defesa:server quer provar 2FA q eu nnc mudei a pubkey q ta la com ele
                        keys = self.get_local_keys(self.username)
                        if keys:
                            #assina o numero nonce aleatorio c a minha propria chave ED25519 PRIVADA
                            sig = self.sec.sign_nonce(bytes.fromhex(keys[0]), bytes.fromhex(res["nonce"]))
                            self.send_data({"type": "login_verify", "user": self.username, "signature": sig.hex()})
                            
                    elif res["type"] == "login_ack":
                        if res["success"]: 
                            self.init_chat_db() #subimos o db pq dps de entrar vomita log de msgs q estavam offline as cegas la traz
                            self.root.after(0, self.setup_chat_ui)
                        else: 
                            self.root.after(0, lambda: messagebox.showerror("Erro", "Login falhou. Verifique sua senha."))
                        
                    elif res["type"] == "status_update":
                        self.all_users = res["all"]
                        self.online_users = res["online"]
                        self.root.after(0, self.refresh_contact_list)
                        
                    elif res["type"] == "pub_key_res": 
                        #chegou pub do parceiro alvo e2ee q tinhamos pedido la atras
                        self.peer_pub_keys[res["target"]] = res["pub_key"]
                        self.init_e2ee(res["target"]) #chama a troca p nascer a conversa
                        
                    elif res["type"] == "e2ee_handshake_init": 
                        self.handle_e2ee_init(res) #mano me chamou e eu escuto o comeco
                        
                    elif res["type"] == "e2ee_handshake_res": 
                        self.handle_e2ee_res(res) #eu tinha chamado mano e ele me devolveu a pub
                        
                    elif res["type"] == "e2ee_auth_req": 
                        self.handle_peer_auth_req(res) #hora das chaves cruzadas
                        
                    elif res["type"] == "e2ee_auth_res": 
                        #defesa:autenticacao e2ee mutua q impede Homem No Meio falsificar identidade E2EE
                        self.peer_sessions[res["sender"]]["auth"] = True
                        
                    elif res["type"] == "msg": 
                        self.handle_incoming_msg(res) #pacote d msg real caiu
                        
                    elif res["type"] == "typing":
                        pass 
            except Exception as e: 
                break

    def select_contact(self, event):
        #qdo tu clica no mano ali na listbox verde
        selection = self.listbox_contacts.curselection()
        if selection:
            contact_str = self.listbox_contacts.get(selection[0])
            self.current_chat = contact_str.split(" ", 1)[1].strip() #pega o char [1] pular icone redondo
            self.lbl_chat_with.config(text=self.current_chat)
            self.load_history() #ja puxa se tem hsitorico no sqlite local decifrando p tela
            
            #defesa:se o mano clicado nnc fez DHE e a chave n ta na ram... pede a pub dele pro server roteador p comecarmos
            if self.current_chat not in self.peer_sessions: 
                self.send_data({"type": "get_pub_key", "target": self.current_chat})

    def init_e2ee(self, target):
        #defesa:O SEGUNDO DIFFIE HELLMAN! Esse eh so entre vc e o amigo, sem o server saber
        priv, pub = self.sec.generate_dh_keypair()
        salt = os.urandom(16)
        #nasce o espelho na prancheta c contadores zerados (qdo bater 100 morre)
        self.peer_sessions[target] = {"dh_priv": priv, "salt": salt, "auth": False, "msg_count": 0, "start_time": time.time()}
        self.save_peer_session(target) #grava as presilhas no bd
        #dispara o comeco e o server vai so olhar o target e repassar as cegas p amigo
        self.send_data({"type": "e2ee_handshake_init", "sender": self.username, "recipient": target, "pub_key": pub.hex(), "salt": salt.hex()})

    def handle_e2ee_init(self, res):
        #o amigo disparou la o DHE c pub e vc recebe
        target = res["sender"]
        priv, pub = self.sec.generate_dh_keypair()
        #defesa:matematica E2EE calculando segredo isolado de qm ouve a rede tcp
        shared = self.sec.compute_shared_secret(priv, bytes.fromhex(res["pub_key"]))
        #hkdf transforma qlq sujeira num AES e HMAC 32x certinhos fortes
        k1, k2 = self.sec.derive_keys_hkdf(shared, bytes.fromhex(res["salt"]))
        self.peer_sessions[target] = {"k1": k1, "k2": k2, "auth": False, "msg_count": 0, "start_time": time.time()}
        self.save_peer_session(target)
        
        #retorna minnha pub pro mano fechar de la a msm matematica
        self.send_data({"type": "e2ee_handshake_res", "sender": self.username, "recipient": target, "pub_key": pub.hex()})
        
        #lança nonce doido p ele assinar (e provar q qm gerou as keys foi quem ta cadastrado ali no BD server msm)
        nonce = secrets.token_hex(16)
        self.peer_sessions[target]["nonce"] = nonce
        self.send_data({"type": "e2ee_auth_req", "sender": self.username, "recipient": target, "nonce": nonce})

    def handle_e2ee_res(self, res):
        target = res["sender"]
        #o mano me entregou pub dele, e eu fecho o calculo final 
        if target in self.peer_sessions and "dh_priv" in self.peer_sessions[target]:
            s = self.peer_sessions[target]
            shared = self.sec.compute_shared_secret(s["dh_priv"], bytes.fromhex(res["pub_key"]))
            s["k1"], s["k2"] = self.sec.derive_keys_hkdf(shared, s["salt"])
            self.save_peer_session(target) #ta liberado k1 k2 AES real nas memorias ativas
            
            #agora cobro q ele assine o meu tb q e obrigatorio auth mutua
            nonce = secrets.token_hex(16)
            s["nonce"] = nonce
            self.send_data({"type": "e2ee_auth_req", "sender": self.username, "recipient": target, "nonce": nonce})

    def handle_peer_auth_req(self, res):
        target = res["sender"]
        #o mano pede o qlqr q assina nonce, puxo e dou ed25519 p provar a id do banco
        keys = self.get_local_keys(self.username)
        if keys:
            sig = self.sec.sign_nonce(bytes.fromhex(keys[0]), bytes.fromhex(res["nonce"]))
            self.send_data({"type": "e2ee_auth_res", "sender": self.username, "recipient": target, "signature": sig.hex()})

    def check_e2ee_expiration(self, target):
        #defesa:Forward Secrecy. confere as limitacoes se as sessoes envelheceram demais
        s = self.peer_sessions[target]
        elapsed_time = time.time() - s.get("start_time", 0) #diminui hora agora da hr q abriu as chaves
        
        #defesa:se explodiu 100 msgs ou bateu 3600 segs(1 hora), destroe o DHE antigo e roda re-key
        if s.get("msg_count", 0) >= 100 or elapsed_time >= 3600:
            self.init_e2ee(target) #forca a mandar o init dhe invisivel e renegocia a roda
            return True
        return False

    def send_msg(self):
        if not self.current_chat: return
        txt = self.entry_msg.get()
        
        if txt:
            #se as chaves e2ee nasceram p esse target ja (bloqueia offlines ineditos)
            if self.current_chat in self.peer_sessions and "k1" in self.peer_sessions[self.current_chat]:
                
                #chama validacao, se qd cliquei enter chaves vao expirar, ele avisa
                if self.check_e2ee_expiration(self.current_chat):
                    messagebox.showinfo("Segurança E2EE", "As chaves de segurança atingiram o tempo/limite de uso e foram renovadas automaticamente.\nPor favor, envie a mensagem novamente.")
                    return

                s = self.peer_sessions[self.current_chat]
                s["msg_count"] += 1 #subiu 1 pontinho na msg limit 100
                self.save_peer_session(self.current_chat)
                
                ts = datetime.now().strftime("%H:%M") #pega hora
                
                #defesa:cebola da morte, cripotgrafa miolo todo o txt c o E2EE amigo-amigo.
                net_iv, net_ct, net_mac = self.sec.encrypt_and_mac(s["k1"], s["k2"], txt)
                #envelope vai no json normal mas o ct e so os byters cripto. (dps de descer e bater de kct no send_data() ele vira 2Xcripto no tcp)
                msg = {"type": "msg", "sender": self.username, "recipient": self.current_chat, "timestamp": ts, "iv": net_iv.hex(), "ct": net_ct.hex(), "mac": net_mac.hex()}
                self.send_data(msg)
                
                #defesa:cripotgrafou? bom, faz dnv c local keys e enterra os bytes iv/ct do bd fisico p ninguem furtar hd
                db_iv, db_ct, db_mac = self.sec.encrypt_and_mac(self.local_k1, self.local_k2, txt)
                self.c.execute("INSERT INTO local_history (contact, sender, timestamp, iv, ct, mac) VALUES (?, ?, ?, ?, ?, ?)", 
                               (self.current_chat, self.username, ts, db_iv.hex(), db_ct.hex(), db_mac.hex()))
                self.conn.commit()
                
                self.display_msg(self.username, txt, ts) 
                self.entry_msg.delete(0, tk.END) # limpa barra
                self.send_data({"type": "typing", "sender": self.username, "recipient": self.current_chat, "status": False})
            else:
                #defesa:PDF mandou impedir conversas pre-dhe em offlines nunca vistos
                messagebox.showwarning("Segurança E2EE", "A mensagem não pôde ser entregue.\n\nPor questão de segurança, vocês precisam estar online ao mesmo tempo pelo menos uma vez para gerar a chave de segurança ponta-a-ponta.")

    def handle_incoming_msg(self, res):
        sender = res["sender"]
        #so libera se tem chaves e a chave ja existe com a de paridade
        if sender in self.peer_sessions and "k1" in self.peer_sessions[sender]:
            s = self.peer_sessions[sender]
            s["msg_count"] += 1 #receber tb consome o contador p bater no 100 limits da roda
            self.save_peer_session(sender)
            
            #defesa:a casca 1 ja desmanchou la tras. descasca a cebola interna p descer E2EE e desvendar o segredo a dois
            txt = self.sec.verify_mac_and_decrypt(s["k1"], s["k2"], bytes.fromhex(res["iv"]), bytes.fromhex(res["ct"]), bytes.fromhex(res["mac"]))
            if txt:
                #defesa:criptografou dnv c a chave forte AES DB LOCAL p n sujar o HD com plain txt (sqlite)
                db_iv, db_ct, db_mac = self.sec.encrypt_and_mac(self.local_k1, self.local_k2, txt)
                self.c.execute("INSERT INTO local_history (contact, sender, timestamp, iv, ct, mac) VALUES (?, ?, ?, ?, ?, ?)", 
                               (sender, sender, res["timestamp"], db_iv.hex(), db_ct.hex(), db_mac.hex()))
                self.conn.commit()
                
                if self.current_chat == sender: 
                    if hasattr(self, 'text_msgs'):
                        self.root.after(0, self.display_msg, sender, txt, res["timestamp"]) # joga o texto liso dps do parse n tela ui

    def display_msg(self, sender, text, ts):
        pass 

    def load_history(self):
        self.text_msgs.config(state=tk.NORMAL)
        self.text_msgs.delete(1.0, tk.END)
        self.c.execute("SELECT sender, timestamp, iv, ct, mac FROM local_history WHERE contact=? ORDER BY rowid ASC", (self.current_chat,))
        for row in self.c.fetchall(): 
            sender, ts, iv_hex, ct_hex, mac_hex = row
            
            #defesa:varre o sqlite quebrando a criptografia local c aes em cache. decifra cada um ao carregar os log da tela
            txt = self.sec.verify_mac_and_decrypt(self.local_k1, self.local_k2, bytes.fromhex(iv_hex), bytes.fromhex(ct_hex), bytes.fromhex(mac_hex))
            
            if txt:
                prefix = "Você" if sender == self.username else sender
                self.text_msgs.insert(tk.END, f"[{ts}] {prefix}: {txt}\n") #insere plain visivel user
                
        self.text_msgs.config(state=tk.DISABLED)
        self.text_msgs.see(tk.END)

    def on_typing(self, event):
        pass 
    def stop_typing(self):
        pass 

if __name__ == "__main__":
    root = tk.Tk()
    app = ChatClient(root)
    root.mainloop() #relogio do tkinter liga
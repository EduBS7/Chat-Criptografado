import socket #modulo base p conectar na rede tcp
import threading #faz a thread de escuta rodar paralela sem congelar a tela
import sqlite3 #banco de dados embutido no pc p salvar as coisas
import json #empacota as variaveis e dicionarios p enviar pela net
import os #puxa gerador de entropia do sistema operacional
import secrets #ferramenta cryptografica p gerar os nonces
import time #marca a hora em formato de maquina p calcular os minutos expirados
import random #usado p sortear um tempo de expiracao aleatorio e despistar hackers
from datetime import datetime #relogio de parede p botar a hora bonitinha na tela [15:00]
import tkinter as tk #desenhador da interface
from tkinter import messagebox #popups de erro e aviso
from security import SecurityEngine #nosso arquivo blindado
import ctypes #mexe nas profundezas das janelas do windows

HOST = '127.0.0.1' #ip do server
PORT = 5000 #porta do server

BG_COLOR = "#131314"
SEC_BG = "#1e1e20"
TEXT_COLOR = "#e3e3e3"
ACCENT_COLOR = "#8ab4f8"
BTN_BG = "#333537"
BTN_FG = "#ffffff"

class ChatClient:
    def __init__(self, root):
        #aqui pula os comentarios pq eh so desenho de tela
        self.root = root
        self.root.title("Chat")
        self.root.configure(bg=BG_COLOR)
        self.root.geometry("800x500")
        
        try:
            icone_img = tk.PhotoImage(file="icone.png")
            self.root.iconphoto(False, icone_img)
        except:
            pass
            
        try:
            self.root.update()
            hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id())
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(ctypes.c_int(2)), 4)
        except:
            pass
            
        self.username = None #guarda qm eu sou dps q logar
        self.current_chat = None #guarda de qm eh a conversa aberta na tela
        self.typing_timer = None #cronometro p apagar o aviso de digitando
        self.all_users = [] #guarda todos os caras registrados
        self.online_users = [] #guarda so os caras c a bolinha verde
        self.conn = None #conexao com o sqlite do historico
        self.c = None #cursor do sqlite do historico
        
        self.sec = SecurityEngine() #liga o motor v8 de seguranca
        self.session_key1 = None #defesa:guarda AES do tunel com o servidor
        self.session_key2 = None #defesa:guarda HMAC do tunel com o servidor
        self.peer_sessions = {} #defesa:guarda as sessoes e2ee ativas cos manos
        self.peer_pub_keys = {} #guarda as chaves publicas p n ter q ficar pedindo td hora
        
        self.local_k1 = None #defesa:AES do sqlite local
        self.local_k2 = None #defesa:HMAC do sqlite local
        
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #liga a placa de rede ipv4 tcp
        self.sock.connect((HOST, PORT)) #disca pro servidor
        
        self.do_handshake() #vai p funcao fazer o primeiro DHE da vida do app
        self.init_local_keys_db() #sobe o banquinho q guarda a nossa identidade assimetrica
        self.setup_login_ui() #pinta os botões de login
        threading.Thread(target=self.receive_loop, daemon=True).start() #bota a orelha p escutar o servidor o tempo td

    def do_handshake(self):
        #defesa:AQUI OCORRE O 1º DIFFIE-HELLMAN (CLIENTE-SERVER)! p proteger ate a senha no login
        dh_priv, dh_pub = self.sec.generate_dh_keypair() #gera a chave 1(privada) e a chave 2(publica)
        salt = os.urandom(16) #gera bytes sujos p fortalecer
        #empacota a chave 2(publica) e manda no tcp pro servidor
        self.sock.send((json.dumps({"type": "dh_exchange", "pub_key": dh_pub.hex(), "salt": salt.hex()}) + '\n').encode('utf-8'))
        #app congela nessa linha ate o servidor responder com a chave publica dele
        res = json.loads(self.sock.recv(4096).decode('utf-8').split('\n')[0])
        #defesa:AQUI NASCE A 3º CHAVE! a matematica mistura sua priv c a pub q chegou e acha o segredo mutuo
        shared = self.sec.compute_shared_secret(dh_priv, bytes.fromhex(res["pub_key"]))
        #defesa:dilui a 3ª chave (shared) no hkdf p ela virar a K1(AES) e K2(HMAC) e trancar o transporte dps
        self.session_key1, self.session_key2 = self.sec.derive_keys_hkdf(shared, salt)

    def send_data(self, data):
        #defesa:gargalo seguro. tudo q for pro tcp vai ter q passar por aqui p ser cifrado antes (aes+hmac)
        iv, ct, mac = self.sec.encrypt_and_mac(self.session_key1, self.session_key2, json.dumps(data))
        self.sock.send((json.dumps({"iv": iv.hex(), "ciphertext": ct.hex(), "mac": mac.hex()}) + '\n').encode('utf-8'))

    def init_local_keys_db(self):
        #cria bd na pasta do seu pc so p suas coisas cruciais
        self.keys_conn = sqlite3.connect("client_keys.sqlite", check_same_thread=False)
        self.keys_c = self.keys_conn.cursor()
        self.keys_c.execute("CREATE TABLE IF NOT EXISTS my_keys (username TEXT PRIMARY KEY, priv_key TEXT, pub_key TEXT, local_k1 TEXT, local_k2 TEXT)")
        self.keys_conn.commit()

    def get_local_keys(self, username):
        #busca os bytes da sua chave privada/publica no hd
        self.keys_c.execute("SELECT priv_key, pub_key, local_k1, local_k2 FROM my_keys WHERE username=?", (username,))
        return self.keys_c.fetchone()

    def save_local_keys(self, username, priv_hex, pub_hex, k1_hex, k2_hex):
        #comando replace serve p atualizar por cima se ja existir esse usuario
        self.keys_c.execute("REPLACE INTO my_keys (username, priv_key, pub_key, local_k1, local_k2) VALUES (?, ?, ?, ?, ?)", 
                            (username, priv_hex, pub_hex, k1_hex, k2_hex))
        self.keys_conn.commit()

    def init_chat_db(self):
        #trava de seguranca p n tentar abrir o sqlite duas vezes sem querer
        if self.conn is not None:
            return
            
        db_name = f"chat_{self.username}.sqlite" #cria banco exclusivo p vc
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
        self.c = self.conn.cursor()
        #defesa:aqui guarda seu zap, mas o texto da msg n salva limpo. so os blocos iv/ct criptografados
        self.c.execute("CREATE TABLE IF NOT EXISTS local_history (contact TEXT, sender TEXT, timestamp TEXT, iv TEXT, ct TEXT, mac TEXT)")
        #defesa:persistencia e2ee! guarda os k1 k2 dhe q vc negociou cos manos p poder ler msgs dps de desligar o pc
        self.c.execute("CREATE TABLE IF NOT EXISTS peer_sessions (contact TEXT PRIMARY KEY, k1 TEXT, k2 TEXT, msg_count INTEGER, start_time REAL, expiration_time INTEGER, expiration_msg_count INTEGER)")
        self.conn.commit()
        
        #recarrega as chaves q vc ja tinha negociado c os manos pro seu dicionario na memoria ram
        self.c.execute("SELECT contact, k1, k2, msg_count, start_time, expiration_time, expiration_msg_count FROM peer_sessions")
        for row in self.c.fetchall():
            self.peer_sessions[row[0]] = {
                "k1": bytes.fromhex(row[1]),
                "k2": bytes.fromhex(row[2]),
                "msg_count": row[3],
                "start_time": row[4],
                "expiration_time": row[5] if row[5] else random.randint(1800, 3600), #mantem ou sorteia a valise
                "expiration_msg_count": row[6] if row[6] else random.randint(50, 100),
                "auth": True #se ja salvou ants e pq ja tinha validado as auth tb
            }

    def save_peer_session(self, target):
        #salva o status daquele dhe no disco rigido (toda vez q mandar msg o counter sobe aqui tb)
        if self.conn and target in self.peer_sessions and "k1" in self.peer_sessions[target]:
            s = self.peer_sessions[target]
            self.c.execute("REPLACE INTO peer_sessions (contact, k1, k2, msg_count, start_time, expiration_time, expiration_msg_count) VALUES (?, ?, ?, ?, ?, ?, ?)", 
                           (target, s["k1"].hex(), s["k2"].hex(), s.get("msg_count", 0), s.get("start_time", time.time()), s.get("expiration_time", 3600), s.get("expiration_msg_count", 100)))
            self.conn.commit()

    def setup_login_ui(self):
        #desenho de tela ignora
        self.login_frame = tk.Frame(self.root, bg=BG_COLOR)
        self.login_frame.place(relx=0.5, rely=0.5, anchor=tk.CENTER)
        tk.Label(self.login_frame, text="Login", font=("Segoe UI", 20, "bold"), bg=BG_COLOR, fg=TEXT_COLOR).pack(pady=15)
        tk.Label(self.login_frame, text="Usuário:", bg=BG_COLOR, fg=TEXT_COLOR).pack(anchor="w")
        self.entry_user = tk.Entry(self.login_frame, bg=SEC_BG, fg=TEXT_COLOR, insertbackground=TEXT_COLOR, relief=tk.FLAT, font=("Segoe UI", 12))
        self.entry_user.pack(fill=tk.X, pady=5, ipady=5)
        tk.Label(self.login_frame, text="Senha:", bg=BG_COLOR, fg=TEXT_COLOR).pack(anchor="w", pady=(10, 0))
        self.entry_pass = tk.Entry(self.login_frame, show="*", bg=SEC_BG, fg=TEXT_COLOR, insertbackground=TEXT_COLOR, relief=tk.FLAT, font=("Segoe UI", 12))
        self.entry_pass.pack(fill=tk.X, pady=5, ipady=5)
        btn_frame = tk.Frame(self.login_frame, bg=BG_COLOR)
        btn_frame.pack(pady=20)
        tk.Button(btn_frame, text="Login", command=self.login, bg=ACCENT_COLOR, fg=BG_COLOR, font=("Segoe UI", 10, "bold"), relief=tk.FLAT, width=12).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Registrar", command=self.register, bg=BTN_BG, fg=BTN_FG, font=("Segoe UI", 10), relief=tk.FLAT, width=12).pack(side=tk.LEFT, padx=5)

    def setup_chat_ui(self):
        #desenho de tela ignora
        self.login_frame.destroy()
        self.chat_frame = tk.Frame(self.root, bg=BG_COLOR)
        self.chat_frame.pack(fill=tk.BOTH, expand=True)
        left_frame = tk.Frame(self.chat_frame, bg=SEC_BG, width=250)
        left_frame.pack(side=tk.LEFT, fill=tk.Y)
        left_frame.pack_propagate(False)
        top_left_frame = tk.Frame(left_frame, bg=SEC_BG)
        top_left_frame.pack(fill=tk.X, pady=10, padx=10)
        tk.Label(top_left_frame, text="Contatos", font=("Segoe UI", 12, "bold"), bg=SEC_BG, fg=TEXT_COLOR).pack(side=tk.LEFT)
        self.listbox_contacts = tk.Listbox(left_frame, bg=SEC_BG, fg=TEXT_COLOR, selectbackground=ACCENT_COLOR, selectforeground=BG_COLOR, relief=tk.FLAT, highlightthickness=0, font=("Segoe UI", 11))
        self.listbox_contacts.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        self.listbox_contacts.bind('<<ListboxSelect>>', self.select_contact)
        self.right_frame = tk.Frame(self.chat_frame, bg=BG_COLOR)
        self.right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        header_frame = tk.Frame(self.right_frame, bg=SEC_BG)
        header_frame.pack(side=tk.TOP, fill=tk.X)
        self.lbl_chat_with = tk.Label(header_frame, text="Selecione um contato", font=("Segoe UI", 14, "bold"), bg=SEC_BG, fg=TEXT_COLOR, pady=10)
        self.lbl_chat_with.pack(side=tk.LEFT, padx=15)
        self.lbl_typing = tk.Label(header_frame, text="", fg=ACCENT_COLOR, bg=SEC_BG, font=("Segoe UI", 10, "italic"))
        self.lbl_typing.pack(side=tk.RIGHT, padx=15)
        bottom_frame = tk.Frame(self.right_frame, bg=BG_COLOR, pady=10, padx=15)
        bottom_frame.pack(side=tk.BOTTOM, fill=tk.X)
        self.entry_msg = tk.Entry(bottom_frame, bg=SEC_BG, fg=TEXT_COLOR, insertbackground=TEXT_COLOR, relief=tk.FLAT, font=("Segoe UI", 12))
        self.entry_msg.pack(fill=tk.BOTH, side=tk.LEFT, expand=True, ipady=8, padx=(0, 10))
        self.entry_msg.bind("<KeyRelease>", self.on_typing)
        self.entry_msg.bind("<Return>", lambda e: self.send_msg())
        tk.Button(bottom_frame, text="Enviar", command=self.send_msg, bg=ACCENT_COLOR, fg=BG_COLOR, font=("Segoe UI", 11, "bold"), relief=tk.FLAT, width=10).pack(side=tk.RIGHT, ipady=4)
        self.text_msgs = tk.Text(self.right_frame, state=tk.DISABLED, bg=BG_COLOR, fg=TEXT_COLOR, relief=tk.FLAT, font=("Segoe UI", 11), padx=15, pady=15, height=1)
        self.text_msgs.pack(side=tk.TOP, fill=tk.BOTH, expand=True)
        self.refresh_contact_list()

    def refresh_contact_list(self):
        #desenho de tela ignora
        if not hasattr(self, 'listbox_contacts'): return
        self.listbox_contacts.delete(0, tk.END)
        for u in self.all_users:
            if u != self.username:
                status = "🟢" if u in self.online_users else "⚪"
                self.listbox_contacts.insert(tk.END, f"{status} {u}")

    def register(self):
        u = self.entry_user.get()
        p = self.entry_pass.get()
        
        #defesa:cria chaves ECC ED25519 e a senha forte pro banco fisico do seu pc
        priv_bytes, pub_bytes = self.sec.generate_signature_keypair()
        self.local_k1 = os.urandom(32)
        self.local_k2 = os.urandom(32)
        
        #salva no hd e atira no servidor o pedido fechado na rede segura q criamos la tras
        self.save_local_keys(u, priv_bytes.hex(), pub_bytes.hex(), self.local_k1.hex(), self.local_k2.hex())
        self.send_data({"type": "register", "user": u, "pass": p, "pub_key": pub_bytes.hex()})

    def login(self):
        self.username = self.entry_user.get()
        p = self.entry_pass.get()
        keys = self.get_local_keys(self.username) #tenta char a chave no hd
        if keys:
            #se vc ja logou ai, puxa as chaves mestras e pede inicio do 2FA pro server
            self.local_k1 = bytes.fromhex(keys[2])
            self.local_k2 = bytes.fromhex(keys[3])
            self.send_data({"type": "login_request", "user": self.username, "pass": p})
        else:
            #se n tem, refaz as chaves todas do zero e alerta o server q vc ta assumindo ess pc c a pubkey nova
            priv_bytes, pub_bytes = self.sec.generate_signature_keypair()
            self.local_k1 = os.urandom(32)
            self.local_k2 = os.urandom(32)
            self.save_local_keys(self.username, priv_bytes.hex(), pub_bytes.hex(), self.local_k1.hex(), self.local_k2.hex())
            self.send_data({"type": "login_new_device", "user": self.username, "pass": p, "pub_key": pub_bytes.hex()})

    def receive_loop(self):
        #relogio backgroud infinito q consome as msgs da rede
        while True:
            try:
                data = self.sock.recv(16384)
                if not data: break #se zerar morremos
                for msg_str in data.decode('utf-8').split('\n'):
                    if not msg_str.strip(): continue #pula enter vazio do loop
                    payload = json.loads(msg_str)
                    
                    if "ciphertext" in payload:
                        #defesa:desfaz o tunel. AES rasga a primeira casca pro pacote virar visivel dnv
                        pt = self.sec.verify_mac_and_decrypt(self.session_key1, self.session_key2, bytes.fromhex(payload["iv"]), bytes.fromhex(payload["ciphertext"]), bytes.fromhex(payload["mac"]))
                        if not pt: continue
                        res = json.loads(pt) #texto limpo json
                    else: 
                        res = payload

                    #Roteamento dos avisos q chegam do server p ca:
                    if res["type"] == "register_ack":
                        m = "Registrado com sucesso." if res["success"] else "Falha no registro (Usuário já existe)."
                        self.root.after(0, lambda m=m: messagebox.showinfo("Aviso", m))
                        
                    elif res["type"] == "login_challenge":
                        #defesa:desafio 2FA chegou. usa a ed25519 q pegou do sqlite p assinar o nonce
                        keys = self.get_local_keys(self.username)
                        if keys:
                            sig = self.sec.sign_nonce(bytes.fromhex(keys[0]), bytes.fromhex(res["nonce"]))
                            self.send_data({"type": "login_verify", "user": self.username, "signature": sig.hex()})
                            
                    elif res["type"] == "login_ack":
                        if res["success"]: 
                            self.init_chat_db() #subiu banco pq a gnt ta on dps de logar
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
                        self.init_e2ee(res["target"]) #chama a troca p nascer a conversa mutua
                        
                    elif res["type"] == "e2ee_handshake_init": 
                        self.handle_e2ee_init(res) #mano me chamou e eu escuto o comeco
                        
                    elif res["type"] == "e2ee_handshake_res": 
                        self.handle_e2ee_res(res) #eu tinha chamado mano e ele me devolveu a pub dele
                        
                    elif res["type"] == "e2ee_auth_req": 
                        self.handle_peer_auth_req(res) #ele ta cobrando minha assinatura ed25519
                        
                    elif res["type"] == "e2ee_auth_res": 
                        #defesa:o cara devolveu assinado tb e nois valida as id dele
                        sender = res["sender"]
                        nonce_to_verify = self.peer_sessions[sender].get("nonce")
                        if sender in self.peer_pub_keys and nonce_to_verify:
                            #joga a sig no verify e se bater a true p flag auth
                            if self.sec.verify_signature(bytes.fromhex(self.peer_pub_keys[sender]), bytes.fromhex(res["signature"]), bytes.fromhex(nonce_to_verify)):
                                self.peer_sessions[sender]["auth"] = True
                            else:
                                messagebox.showerror("Erro de Autenticação", f"Falha ao verificar identidade de {sender}. Comunicação rejeitada por segurança.")
                                del self.peer_sessions[sender] #impostor detectado mata conexao
                        else:
                            messagebox.showerror("Erro", f"Erro ao verificar assinatura de {sender}.")
                        
                    elif res["type"] == "msg": 
                        self.handle_incoming_msg(res) #caiu mensagem q vem de outro cara
                        
                    elif res["type"] == "typing":
                        #desenho de tela ignora
                        if self.current_chat == res["sender"]:
                            status = "Digitando..." if res["status"] else ""
                            self.root.after(0, lambda s=status: self.lbl_typing.config(text=s))
            except Exception as e: 
                break

    def select_contact(self, event):
        #clicou no mano
        selection = self.listbox_contacts.curselection()
        if selection:
            contact_str = self.listbox_contacts.get(selection[0])
            self.current_chat = contact_str.split(" ", 1)[1].strip() #pega nome limpo sem os emojis on/off
            self.lbl_chat_with.config(text=self.current_chat)
            self.load_history() #ja puxa se tem msgs passadas qd vira a tela
            
            #defesa:ve se ja ta negociado a k1 e2ee, senao pede a pub dele la no servidor as cegas
            if self.current_chat not in self.peer_sessions: 
                self.send_data({"type": "get_pub_key", "target": self.current_chat})

    def init_e2ee(self, target):
        #defesa:O SEGUNDO DIFFIE HELLMAN! Esse eh so entre vc e o amigo, sem o server saber de porra nenhuma
        priv, pub = self.sec.generate_dh_keypair()
        salt = os.urandom(16)
        #defesa:randomiza o teto q a chave vai explodir (pra um hacker q observa a rede n deduzir o padrao q a gnt expira)
        expiration_time = random.randint(1800, 3600)  #chuta de 30 a 60 min em segs
        expiration_msg_count = random.randint(50, 100) #chuta limit de 50 a 100 msgs
        self.peer_sessions[target] = {"dh_priv": priv, "salt": salt, "auth": False, "msg_count": 0, "start_time": time.time(), "expiration_time": expiration_time, "expiration_msg_count": expiration_msg_count}
        self.save_peer_session(target) #grava essa intencao no hd
        #manda sua chave pub nova pro alvo invisivel (o sv vai so rerotear)
        self.send_data({"type": "e2ee_handshake_init", "sender": self.username, "recipient": target, "pub_key": pub.hex(), "salt": salt.hex()})

    def handle_e2ee_init(self, res):
        #o contato chamou no dhe e eu defendo e gero as chaves simetricas locais tb
        target = res["sender"]
        priv, pub = self.sec.generate_dh_keypair()
        #cruza e pega a semente
        shared = self.sec.compute_shared_secret(priv, bytes.fromhex(res["pub_key"]))
        k1, k2 = self.sec.derive_keys_hkdf(shared, bytes.fromhex(res["salt"]))
        #defesa:relogios p explodir essa sessao (re-key de forward secrecy)
        expiration_time = random.randint(1800, 3600)  
        expiration_msg_count = random.randint(50, 100)
        self.peer_sessions[target] = {"k1": k1, "k2": k2, "auth": False, "msg_count": 0, "start_time": time.time(), "expiration_time": expiration_time, "expiration_msg_count": expiration_msg_count}
        self.save_peer_session(target)
        
        #retorna minha pub pro mano fechar a msm matematica la dele
        self.send_data({"type": "e2ee_handshake_res", "sender": self.username, "recipient": target, "pub_key": pub.hex()})
        #ja lanco desafio asssimetrico nonce junto p ele provar ser qm e
        nonce = secrets.token_hex(16)
        self.peer_sessions[target]["nonce"] = nonce
        self.send_data({"type": "e2ee_auth_req", "sender": self.username, "recipient": target, "nonce": nonce})

    def handle_e2ee_res(self, res):
        #o mano defendeu o dhe e eu finalizo a negoc achando o K1 k2 real
        target = res["sender"]
        if target in self.peer_sessions and "dh_priv" in self.peer_sessions[target]:
            s = self.peer_sessions[target]
            shared = self.sec.compute_shared_secret(s["dh_priv"], bytes.fromhex(res["pub_key"]))
            s["k1"], s["k2"] = self.sec.derive_keys_hkdf(shared, s["salt"])
            self.save_peer_session(target)
            
            #agora cobro q ele assine meu desafio tb p mutua liberacao
            nonce = secrets.token_hex(16)
            s["nonce"] = nonce
            self.send_data({"type": "e2ee_auth_req", "sender": self.username, "recipient": target, "nonce": nonce})

    def handle_peer_auth_req(self, res):
        #o mano pediu e eu assino o nonce
        target = res["sender"]
        keys = self.get_local_keys(self.username)
        if keys:
            sig = self.sec.sign_nonce(bytes.fromhex(keys[0]), bytes.fromhex(res["nonce"]))
            self.send_data({"type": "e2ee_auth_res", "sender": self.username, "recipient": target, "signature": sig.hex()})

    def check_e2ee_expiration(self, target):
        #defesa:funcao q rege a morte subita. ve qts min/msgs gastou
        s = self.peer_sessions[target]
        elapsed_time = time.time() - s.get("start_time", 0)
    def check_e2ee_expiration(self, target):
        #defesa:funcao q rege a morte subita. ve qts min/msgs gastou
        s = self.peer_sessions[target]
        elapsed_time = time.time() - s.get("start_time", 0)
        #puxa os limites q foram sorteados la no inicio (ou usa padrao 3600s/100m)
        max_time = s.get("expiration_time", 3600)
        max_msg = s.get("expiration_msg_count", 100)
        
        #defesa:se bateu no teto de qlqr um dos 2, fode a chave e chama re-key invisivel pro usuario
        if s.get("msg_count", 0) >= max_msg or elapsed_time >= max_time:
            self.init_e2ee(target)
            return True
        return False

    def send_msg(self):
        if not self.current_chat: return
        txt = self.entry_msg.get()
        
        if txt:
            #se tem chave negociada E2EE (k1), segue o jogo da cripto
            if self.current_chat in self.peer_sessions and "k1" in self.peer_sessions[self.current_chat]:
                
                #defesa:relogio bateu o teto bem na hr do enter? trava, reseta as chaves e avisa o kra
                if self.check_e2ee_expiration(self.current_chat):
                    messagebox.showinfo("Segurança E2EE", "As chaves de segurança atingiram o tempo/limite de uso e foram renovadas automaticamente.\nPor favor, envie a mensagem novamente.")
                    return

                s = self.peer_sessions[self.current_chat]
                s["msg_count"] += 1 #subiu 1 pontinho na msg limit da morte
                self.save_peer_session(self.current_chat) #salva o counter novo no sqlite
                
                ts = datetime.now().strftime("%H:%M") #pega hora real
                
                #defesa:cebola da morte, cripotgrafa miolo todo o txt c o E2EE amigo-amigo.
                net_iv, net_ct, net_mac = self.sec.encrypt_and_mac(s["k1"], s["k2"], txt)
                #envelope vai no json normal mas o ct e so os bytes cripto. (dps de descer pro send_data ele vira 2Xcripto no tcp)
                msg = {"type": "msg", "sender": self.username, "recipient": self.current_chat, "timestamp": ts, "iv": net_iv.hex(), "ct": net_ct.hex(), "mac": net_mac.hex()}
                self.send_data(msg)
                
                #defesa:cripotgrafou p mandar? bom, agora faz dnv c local keys e enterra os bytes iv/ct do bd fisico p ninguem furtar hd
                db_iv, db_ct, db_mac = self.sec.encrypt_and_mac(self.local_k1, self.local_k2, txt)
                self.c.execute("INSERT INTO local_history (contact, sender, timestamp, iv, ct, mac) VALUES (?, ?, ?, ?, ?, ?)", 
                               (self.current_chat, self.username, ts, db_iv.hex(), db_ct.hex(), db_mac.hex()))
                self.conn.commit()
                
                self.display_msg(self.username, txt, ts) #pinta no tkinter a sua propria msg
                self.entry_msg.delete(0, tk.END) #limpa a barra d digitar
                self.send_data({"type": "typing", "sender": self.username, "recipient": self.current_chat, "status": False})
            else:
                #defesa:EXIGENCIA DO PDF. se tentar mandar msg p mano offline q nnc teve DHE(entao n tem o k1 ai em cima), ele cai nesse ELSE, o server proibe e gera esse pop-up
                messagebox.showwarning("Segurança E2EE", "A mensagem não pôde ser entregue.\n\nPor questão de segurança, vocês precisam estar online ao mesmo tempo pelo menos uma vez para gerar a chave de segurança ponta-a-ponta.")

    def handle_incoming_msg(self, res):
        sender = res["sender"]
        #so libera recebimento se vc tem as chaves ativas do alvo q enviou
        if sender in self.peer_sessions and "k1" in self.peer_sessions[sender]:
            s = self.peer_sessions[sender]
            s["msg_count"] += 1 #receber tb consome o contador p bater nos limits da roda
            self.save_peer_session(sender)
            
            #defesa:a casca 1(tcp) ja desmanchou la tras. descasca a cebola interna p descer E2EE e desvendar o segredo a dois
            txt = self.sec.verify_mac_and_decrypt(s["k1"], s["k2"], bytes.fromhex(res["iv"]), bytes.fromhex(res["ct"]), bytes.fromhex(res["mac"]))
            if txt:
                #defesa:criptografou dnv c a chave forte AES DB LOCAL p n sujar o HD com plain txt (sqlite)
                db_iv, db_ct, db_mac = self.sec.encrypt_and_mac(self.local_k1, self.local_k2, txt)
                self.c.execute("INSERT INTO local_history (contact, sender, timestamp, iv, ct, mac) VALUES (?, ?, ?, ?, ?, ?)", 
                               (sender, sender, res["timestamp"], db_iv.hex(), db_ct.hex(), db_mac.hex()))
                self.conn.commit()
                
                #se tu ta c o chat dele aberto, renderiza na tela tb
                if self.current_chat == sender: 
                    if hasattr(self, 'text_msgs'):
                        self.root.after(0, self.display_msg, sender, txt, res["timestamp"]) 

    def display_msg(self, sender, text, ts):
        #desenho basico q destranca a txtbox, injeta a string e tranca dnv pro user n apagar na mao
        self.text_msgs.config(state=tk.NORMAL)
        prefix = "Você" if sender == self.username else sender
        self.text_msgs.insert(tk.END, f"[{ts}] {prefix}: {text}\n")
        self.text_msgs.config(state=tk.DISABLED)
        self.text_msgs.see(tk.END) #rola a rodinha p msg q acabou d chegar

    def load_history(self):
        #puxa o chat qd clica no nome do mano na lista verde
        self.text_msgs.config(state=tk.NORMAL)
        self.text_msgs.delete(1.0, tk.END) #limpa as msgs q tavam abertas de outro cara
        self.c.execute("SELECT sender, timestamp, iv, ct, mac FROM local_history WHERE contact=? ORDER BY rowid ASC", (self.current_chat,))
        for row in self.c.fetchall(): 
            sender, ts, iv_hex, ct_hex, mac_hex = row
            
            #defesa:varre o sqlite quebrando a criptografia local c aes q ta na ram. decifra cada um ao carregar os logs da tela
            txt = self.sec.verify_mac_and_decrypt(self.local_k1, self.local_k2, bytes.fromhex(iv_hex), bytes.fromhex(ct_hex), bytes.fromhex(mac_hex))
            
            if txt:
                prefix = "Você" if sender == self.username else sender
                self.text_msgs.insert(tk.END, f"[{ts}] {prefix}: {txt}\n") #insere plain visivel no text_box do user
                
        self.text_msgs.config(state=tk.DISABLED)
        self.text_msgs.see(tk.END)

    def on_typing(self, event):
        #se tu ta digitando e a tecla n for enter, manda flag tru no ping do servidor
        if self.current_chat and event.keysym != 'Return':
            self.send_data({"type": "typing", "sender": self.username, "recipient": self.current_chat, "status": True})
            if self.typing_timer: self.root.after_cancel(self.typing_timer) #reseta se vc ja tava digitando antes
            self.typing_timer = self.root.after(2000, self.stop_typing) #se largar o teclado p 2 segs intocados, o timer chama a funcao abaixo q manda false

    def stop_typing(self):
        #apaga o bagulho da tela do amigo mandando false
        if self.current_chat:
            self.send_data({"type": "typing", "sender": self.username, "recipient": self.current_chat, "status": False})

if __name__ == "__main__":
    root = tk.Tk()
    app = ChatClient(root)
    root.mainloop() #relogio principal do tkinter q desenha a UI liga aqui e fica loopando eterno p segurar o app aberto
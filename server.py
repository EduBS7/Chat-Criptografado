import socket #puxa a biblioteca base pra criar conexoes de rede tcp
import threading #permite que o servidor atenda varios clientes ao msm tempo sem congelar
import sqlite3 #banco de dados leve q cria um arquivo local p guardar usuarios e msgs offline
import json #empacota nossos dicionarios python em texto p poder mandar pelo cabo da internet
import secrets #ferramenta do python p gerar numeros aleatorios impossiveis de prever (nonce)
import time #puxa o relogio interno do pc p gente checar qdo a sessao de cripto venceu
from security import SecurityEngine #traz todo o nosso motor de criptografia q fizemos separado

HOST = '127.0.0.1' #define q o servidor vai rodar localmente na sua propria maquina
PORT = 5000 #porta de comunicacao q escolhemos pro tcp

clients = {} #dicionario q mapeia qual usuario ta atrelado a qual socket de conexao
client_sessions = {} #defesa:guarda as chaves AES e HMAC exclusivas de cada conexao de rede p o tunel
db_lock = threading.Lock() #trava de semaforo p impedir q duas threads editem o sqlite ao msm tempo e corrompa
sec = SecurityEngine() #instancia a classe de seguranca p servidor poder usar o motor
pending_challenges = {} #dicionario temporario q guarda os desafios de login q o server mandou ate o cliente assinar

def init_db():
    #abre a conexao c o arquivo do banco de dados (cria o arquivo se ele n existir ainda)
    with sqlite3.connect("server_db.sqlite") as conn:
        c = conn.cursor() #cria o cursor p poder rodar os comandos sql
        #defesa:cria tabela de usuarios guardando so o hash do argon2 e a pubkey(ngm sabe a senha real)
        c.execute("CREATE TABLE IF NOT EXISTS users (username TEXT UNIQUE, password_hash TEXT, public_key TEXT)")
        #defesa:cria tabela de correios. o 'payload' guarda a msg q ja ta trancada com cripto ponta-a-ponta (server cego)
        c.execute("CREATE TABLE IF NOT EXISTS offline_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT, recipient TEXT, timestamp TEXT, payload TEXT)")
        conn.commit() #salva as tabelas no arquivo de vdd

def secure_send(sock, data_dict):
    #funcao q envelopa toda a saida de dados do servidor
    keys = client_sessions.get(sock) #tenta pegar as chaves de transporte daquele socket
    if keys:
        #defesa:se o handshake ja rolou, converte o dicionario p string json
        pt = json.dumps(data_dict)
        #defesa:cifra a string c a chave AES da rede e tira a integridade HMAC
        iv, ct, mac = sec.encrypt_and_mac(keys[0], keys[1], pt)
        #monta a casca do pacote so c os lixos hexadecimais
        payload = {"iv": iv.hex(), "ciphertext": ct.hex(), "mac": mac.hex()}
        try: sock.send((json.dumps(payload) + '\n').encode('utf-8')) #manda c quebra de linha p tcp n aglutinar
        except: pass #se der erro de conexao cortada, ignora
    else:
        #se a chave n existe (pq tao no meio do primeiro handshake de todos), manda o json limpo
        try: sock.send((json.dumps(data_dict) + '\n').encode('utf-8'))
        except: pass

def broadcast_status():
    #fofoqueiro do server: avisa geral quem conectou ou caiu
    online_users = list(clients.keys()) #pega a lista de nomes q tao no dicionario de conexoes ativas
    with sqlite3.connect("server_db.sqlite") as conn:
        c = conn.cursor()
        c.execute("SELECT username FROM users") #varre o banco atras de todas as contas registradas
        all_users = [row[0] for row in c.fetchall()] #monta uma lista so c os nomes
    msg_dict = {"type": "status_update", "online": online_users, "all": all_users}
    for user, sock in clients.items():
        #dispara a fofoca embalada no secure_send pra todo mundo q ta online no momento
        secure_send(sock, msg_dict)

def handle_client(conn_socket, addr):
    #essa eh a thread de vida inteira de um cliente. cada mano q conecta ganha uma funcao dessa
    current_user = None #comeca como anonimo
    try:
        while True: #loop infinito esperando os pacotes chegarem
            data = conn_socket.recv(16384) #buffer gigante reservado p aguentar os json gordinhos de cripto
            if not data: break #se o recv voltar vazio, eh pq o cliente fechou o app ou caiu a net
            msgs = data.decode('utf-8').split('\n') #decodifica bytes p string e corta nos enters q a gnt mandou
            for msg_str in msgs: #itera pq o tcp as vzs manda 2 msgs grudadas no msm envio
                if not msg_str.strip(): continue #se for so um espaco vazio, pula pro prox
                payload = json.loads(msg_str) #transforma a string dnv num dicionario manipulavel
                
                #verifica se o pacote tem a casca blindada
                if "ciphertext" in payload:
                    keys = client_sessions.get(conn_socket) #pega a chave AES da rede desse cara
                    if not keys: continue #se ele mandou blindado mas eu n tenho a chave p abrir, joga no lixo
                    #defesa:desfaz o transporte. checa o HMAC p ver se hacker mudou 1 bit no caminho, dps desfaz AES
                    plaintext = sec.verify_mac_and_decrypt(keys[0], keys[1], bytes.fromhex(payload["iv"]), bytes.fromhex(payload["ciphertext"]), bytes.fromhex(payload["mac"]))
                    if not plaintext: continue #se falhou a validacao mac, dropa o pacote
                    request = json.loads(plaintext) #agr q ta legivel, decodifica o coracao do pacote
                else: 
                    request = payload #se n tem a tag de cifrado, e pq eh um handshake em texto claro

                #---------- ROTEAMENTO DAS REQUISICOES ----------
                if request["type"] == "dh_exchange":
                    #defesa:inicio da construcao do tunel TCP seguro
                    dh_priv, dh_pub = sec.generate_dh_keypair() #server tira um par DHE do bolso dele
                    #cruza a pub do cliente c a priv do server p chegar na magia do segredo compartilhado
                    shared = sec.compute_shared_secret(dh_priv, bytes.fromhex(request["pub_key"]))
                    #defesa:joga o segredo + salt no liquidificador do hkdf p extrair k1 e k2
                    k1, k2 = sec.derive_keys_hkdf(shared, bytes.fromhex(request["salt"]))
                    client_sessions[conn_socket] = (k1, k2) #guarda as chaves na ram atreladas a esse soquete
                    #responde c a pub key do server pro cliente poder fazer a msm matematica do lado de la
                    conn_socket.send((json.dumps({"type": "dh_exchange_ack", "pub_key": dh_pub.hex()}) + '\n').encode('utf-8'))

                elif request["type"] == "register":
                    try:
                        #defesa:recebe a senha no json trancado, mas tranca dnv c argon2 antes de botar no sqlite
                        pwd_hash = sec.hash_password(request["pass"])
                        with db_lock: #puxa a cancela p n dar erro se 2 caras se registrarem no msm milisegundo
                            with sqlite3.connect("server_db.sqlite") as conn_db:
                                c = conn_db.cursor()
                                #salva nome, senha no argon2 e a chave publica ed25519 de assinatura
                                c.execute("INSERT INTO users (username, password_hash, public_key) VALUES (?, ?, ?)", (request["user"], pwd_hash, request["pub_key"]))
                                conn_db.commit()
                                secure_send(conn_socket, {"type": "register_ack", "success": True}) #avisa q deu bom
                    except: secure_send(conn_socket, {"type": "register_ack", "success": False}) #cai no except se o user ja existir

                elif request["type"] == "login_request":
                    #o cara quer logar, vms ver se ele existe e sabe a senha
                    with sqlite3.connect("server_db.sqlite") as conn_db:
                        c = conn_db.cursor()
                        c.execute("SELECT public_key, password_hash FROM users WHERE username=?", (request["user"],))
                        row = c.fetchone()
                        #defesa:bota a senha q chegou no verify do argon2 p ver se gera o msm hash q ta guardado
                        if row and sec.verify_password(row[1], request.get("pass", "")):
                            #senha ta certa, mas o app exige q o pc prove q tbm tem a priv_key (2FA)
                            nonce = secrets.token_hex(32) #gera numero doido e enorme
                            #guarda na prancheta do server o nonce q mandou p esse kra
                            pending_challenges[conn_socket] = {"user": request["user"], "nonce": nonce, "pub_key": row[0]}
                            secure_send(conn_socket, {"type": "login_challenge", "nonce": nonce}) #envia o desafio
                        else: secure_send(conn_socket, {"type": "login_ack", "success": False}) #senha errada ou cara n existe

                elif request["type"] == "login_verify":
                    #o cliente devolveu o desafio assinado, hora de averiguar
                    ch = pending_challenges.get(conn_socket) #pega a prancheta desse cara
                    #defesa:pega a chave publica q ta no bd e usa p verificar se a assinatura bate com a priv_key dele
                    if ch and sec.verify_signature(bytes.fromhex(ch["pub_key"]), bytes.fromhex(request["signature"]), bytes.fromhex(ch["nonce"])):
                        current_user = request["user"] #passou no teste! logado com sucesso
                        clients[current_user] = conn_socket #associa q o nome dele ta atrelado a essa linha telefonica (socket)
                        secure_send(conn_socket, {"type": "login_ack", "success": True})
                        broadcast_status() #avisa geral q ele entrou
                        
                        with db_lock:
                            with sqlite3.connect("server_db.sqlite") as conn_db:
                                c = conn_db.cursor()
                                #defesa:procura na caixa postal tudo q madaram enqto ele tava fora
                                c.execute("SELECT payload FROM offline_messages WHERE recipient=?", (current_user,))
                                for row in c.fetchall():
                                    secure_send(conn_socket, json.loads(row[0])) #vomita os json das msgs q tavam presas
                                    time.sleep(0.05) #da um respiro de 50 milisegundos pro tcp da rede n congestionar
                                c.execute("DELETE FROM offline_messages WHERE recipient=?", (current_user,)) #limpa a caixa postal
                                conn_db.commit()
                    else: secure_send(conn_socket, {"type": "login_ack", "success": False}) #fraude de assinatura, nega
                
                elif request["type"] == "login_new_device":
                    #o cara logou de um pc q n tem a chave, entao forcou reset da pub_key
                    u = request["user"]
                    p = request["pass"]
                    new_pub_key = request["pub_key"]
                    with sqlite3.connect("server_db.sqlite") as conn_db:
                        c = conn_db.cursor()
                        c.execute("SELECT password_hash FROM users WHERE username=?", (u,))
                        row = c.fetchone()
                        #defesa:se a senha do argon2 bater dnv
                        if row and sec.verify_password(row[0], p):
                            with db_lock:
                                c.execute("UPDATE users SET public_key=? WHERE username=?", (new_pub_key, u)) #muda pubkey dele no bd
                                #defesa extrema:como a privkey velha sumiu, ele nnc mais vai ler oq ta no correio antigo. apaga p poupar espaco
                                c.execute("DELETE FROM offline_messages WHERE recipient=?", (u,))
                                conn_db.commit()
                            current_user = u
                            clients[current_user] = conn_socket
                            secure_send(conn_socket, {"type": "login_ack", "success": True})
                            broadcast_status()
                        else:
                            secure_send(conn_socket, {"type": "login_ack", "success": False})

                elif request["type"] == "get_pub_key":
                    #alguem ta pedindo o perfil publico de um amigo p iniciar DHE com ele
                    with sqlite3.connect("server_db.sqlite") as conn_db:
                        c = conn_db.cursor()
                        c.execute("SELECT public_key FROM users WHERE username=?", (request["target"],))
                        row = c.fetchone()
                        if row: secure_send(conn_socket, {"type": "pub_key_res", "target": request["target"], "pub_key": row[0]})

                elif request["type"] in ["e2ee_handshake_init", "e2ee_handshake_res", "e2ee_auth_req", "e2ee_auth_res", "msg", "typing"]:
                    #defesa:aqui o servidor vira as costas e finge demencia. ele so acha o endereco e repassa os bytes cifrados
                    target = request.get("recipient") or request.get("target")
                    if target in clients: 
                        secure_send(clients[target], request) #repasse direto pro amigo q ta on
                    elif request["type"] == "msg":
                        #se o amigo caiu e for pacote msg, guarda as cegas no sqlite da caixa postal
                        with db_lock:
                            with sqlite3.connect("server_db.sqlite") as conn_db:
                                c = conn_db.cursor()
                                c.execute("INSERT INTO offline_messages (sender, recipient, timestamp, payload) VALUES (?, ?, ?, ?)", (request["sender"], target, request["timestamp"], json.dumps(request)))
                                conn_db.commit()
    except: pass #qualquer engasgo critico, mata a thread e desconecta
    finally:
        #bloco de limpeza. se cair do app, limpa o nome do cara dos ativos
        if current_user in clients: del clients[current_user]
        broadcast_status() #fofoca q caiu
        conn_socket.close() #encerra a ligacao fisica do soquete

def start_server():
    #funcao pai q liga o bagulho
    init_db() #forca o banco a nascer
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #configura protoco ipv4 e tcp
    server.bind((HOST, PORT)) #pluga o server na porta designada
    server.listen() #bota o ouvidinho na parede
    while True: #fica rodando ate alguem desligar a maquina
        conn, addr = server.accept() #pausa aqui qdo alguem bate na porta e guarda o endereco
        #cria uma thread paralela so p ele chamando a handle_client e volta p ouvir o prox
        threading.Thread(target=handle_client, args=(conn, addr)).start()

if __name__ == "__main__":
    start_server() #gatilho q roda qdo damos enter no prompt
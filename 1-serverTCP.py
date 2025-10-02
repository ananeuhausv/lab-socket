# Importa todas as funções e classes do módulo socket.
from socket import *

# Define o host para o servidor.
meuHost = ''
# Define a porta em que o servidor irá escutar.
minhaPorta = 5001

# Cria um objeto socket
# AF_INET == protocolo de endereco IP
# SOCK_STREAM == protocolo de transferência TCP
sockobj = socket(AF_INET, SOCK_STREAM)
# Cria a tupla de endereço 
orig = (meuHost, minhaPorta)
# Associa o socket ao endereço e porta especificados
sockobj.bind(orig)
# Coloca o socket em modo de escuta, aguardando conexões
sockobj.listen(1)

while True:
    conn, cliente = sockobj.accept() # Quando uma conexão é aceita, retorna um novo socket e o endereço do cliente
    print('Conectado por:', cliente) # Imprime o endereço do cliente conectado

    while True:
        recvMsg = conn.recv(1024) # Recebe dados do cliente (até 1024 bytes)
        if recvMsg == b'\x18' or not recvMsg:   # interrompe quando receber ctrl-X (em bytes)
            break
        print(cliente, recvMsg.decode()) # Decodifica e imprime a mensagem recebida do cliente
    break

print('Finalizando conexão do cliente', cliente) # Imprime mensagem de finalização da conexão
conn.close() # Fecha o socket de conexão com o cliente

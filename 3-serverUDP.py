#Importa todas as funções e classes do módulo socket
from socket import *

# Define o host e a porta
meuHost = ''
minhaPorta = 5000

# Cria um objeto socket, que é um endpoint para comunicação
# AF_INET == protocolo de endereco IP
# SOCK_DGRAM == protocolo de transferência UDP
sockobj = socket(AF_INET, SOCK_DGRAM)

#Cria uma tupla com o host e a porta, que representa o endereço do servidor
orig = (meuHost, minhaPorta)

# Associa o socket ao endereço do servidor
sockobj.bind(orig)

while True: 
    #
    recvMsg, cliente = sockobj.recvfrom(1024) # Recebe dados do cliente
    if recvMsg == b'\x18' or not recvMsg:   # interrompe quando receber ctrl-X (em bytes)
        break
    print(cliente, recvMsg.decode()) # Decodifica a mensagem recebida de bytes para string e imprime

#Após o loop ser interrompido, o socket é fechado. 
sockobj.close()

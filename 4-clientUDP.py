#Importa todas as funções e classes do módulo socket.
from socket import *
# Define o endereço IP do servidor (localhost)
meuHost = '127.0.0.1'
# Define a porta do servidor para a qual as mensagens serão enviadas.
minhaPorta = 5000

# Cria um objeto socket para comunicação UDP.
sockobj = socket(AF_INET, SOCK_DGRAM)
# Cria uma tupla com o host e a porta do servidor.
dest = (meuHost, minhaPorta)

print('Para sair use CTRL+X\n') # Informa ao usuário como sair do programa.
msg = '' # Inicializa a variável msg como uma string vazia.
while msg != '\x18': # Loop até que o usuário insira o caractere de controle CTRL+X.
    msg = input() # Lê uma linha de entrada do usuário.
    sockobj.sendto(msg.encode(), dest) # Envia a mensagem codificada, em bytes, para o servidor.

# Fecha o socket após sair do loop.
sockobj.close()
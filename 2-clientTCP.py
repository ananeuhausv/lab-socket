# Importa todas as funções e classes do módulo socket.
from socket import *

# Define o endereço IP do servidor ao qual se conectar.
meuHost = '127.0.0.1'
# Define a porta do servidor, que deve ser a mesma que o servidor está escutando.
minhaPorta = 5001

# Cria um objeto socket
sockobj = socket(AF_INET, SOCK_STREAM)
# Cria a tupla de endereço do servidor
dest = (meuHost, minhaPorta)
# Conecta o socket ao endereço do servidor
sockobj.connect(dest)

print('Para sair use CTRL+X\n')
msg = '' # Inicializa a variável msg como uma string vazia
while msg != '\x18':
    msg = input() # Lê a mensagem do usuário
    sockobj.send(msg.encode()) # Envia a mensagem codificada, em bytes, para o servidor

sockobj.close() # Fecha o socket

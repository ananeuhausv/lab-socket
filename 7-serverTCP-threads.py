import socket
import threading

def handle_client(client_socket):
    # Recebe a mensagem do cliente
    request = client_socket.recv(1024)
    print(f"Recebido: {request.decode('utf-8')}")
    # Envia uma resposta ao cliente
    client_socket.send(b"Mensagem recebida com sucesso")
    client_socket.close()

def server():
    server_ip = "127.0.0.1"
    server_port = 5001

    server = socket.socket(socket.AF_INET,
    socket.SOCK_STREAM)
    server.bind((server_ip, server_port))
    server.listen(5)
    print("Servidor aguardando conexões...")

    while True:
        client_socket, addr = server.accept()
        print(f"Conexão de {addr}")
        client_handler = threading.Thread(target=handle_client, args=(client_socket,))
        client_handler.start()

if __name__ == "__main__":
    server()


import socket

def server():
    server_ip = "127.0.0.1"
    server_port = 80

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((server_ip, server_port))
    server.listen(5)
    print("Servidor Web aguardando conexões...")

    client_socket, addr = server.accept()
    print(f"Conexão de {addr}")

    # Recebe a requisição HTTP
    request = client_socket.recv(1024)
    print(f"Requisição recebida: {request.decode('utf-8')}")

    # Resposta HTTP simples
    http_response = """HTTP/1.1 200 OK
    Content-Type: text/html; charset=UTF-8

    <html>
        <body>
            <h1>Bem-vindo ao servidor Web!</h1>
            <p>Este é um exemplo de resposta HTTP simples.</p>
        </body>
    </html>
    """
        
    client_socket.sendall(http_response.encode())
    client_socket.close()
    
if __name__ == "__main__":
 server()



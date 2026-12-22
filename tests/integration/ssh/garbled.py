import socket

with socket.create_server(("127.0.0.1", 22)) as server:
    while True:
        conn, _ = server.accept()
        with conn:
            conn.sendall(b"SSH-2.0-\xff\xfe\xe4\r\n")
            conn.recv(1024)

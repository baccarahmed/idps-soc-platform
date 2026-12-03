import socket

s = socket.socket()
r = s.connect_ex(('127.0.0.1', 9100))
print(f'connect_ex result: {r}')
s.close()

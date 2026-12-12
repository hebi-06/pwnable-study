# ssp_001
해당 문제는 32비트 카나리 릭하고 bof 하는 문제이며
카나리가 save rbp 앞에 있다는 것을 이용해서 box 는
rbp - 0x88에 있으므로 0x80이후의 값들을 읽으면 카나리를 릭할 수 있다는 것을 알수 있으며
4byte 카나리 값을 P로 읽은 후 
name에서 오버 플로우를 하면 됨 name 은 rbp로 부터 0x40 만큼 떨어져 있으며
어셈블리 코드 최하단을 보면 save EDI를 만들기 때문에
기존에 있던 32bit와 다르게 
0x40 byte buffer + canary + saved EDI + saved rbp + return address
로 구성되어 있ㅇ므

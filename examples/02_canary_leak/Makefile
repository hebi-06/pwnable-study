CFLAGS = -no-pie -fcf-protection=none
all: vuln
vuln: vuln.c
	gcc $(CFLAGS) -o vuln vuln.c
run: vuln
	python3 exploit.py
debug: vuln
	gdb ./vuln
clean:
	rm -f vuln
-no-pie -fcf-protection=none

gcc -no-pie -fcf-protection=none -o vuln vuln.c
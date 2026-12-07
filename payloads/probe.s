	.section	__TEXT,__text,regular,pure_instructions
	.globl	_start
	.align	2
_start:
	mov	x0, #1
	adr	x1, msg
	mov	x2, #6
	mov	x16, #4
	svc	#0x80

	mov	x0, #0
	mov	x16, #1
	svc	#0x80

	.align	3
msg:
	.ascii	"AMFI_OK\n"

/* Fugu12 stage1: 最小可注入 dylib，构造函数只做标记（后续放 execve） */
int fugu12_stage1_marker = 0x46554755;

__attribute__((constructor)) static void fugu12_init(void) {
    /* 占位：这里将来用原始 syscall 拉起重越狱脚本 */
    fugu12_stage1_marker++;
}

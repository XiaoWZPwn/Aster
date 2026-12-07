// f12readmem.c - 读取指定 pid 的指定内存地址（越狱态 task_for_pid + mach_vm_read_overwrite）
// freestanding + 直接 extern mach 函数（避免 SDK 头文件类型差异）
typedef unsigned int mach_port_t;
typedef unsigned int kern_return_t;
typedef unsigned long long mach_vm_address_t;
typedef unsigned long long mach_vm_size_t;
typedef unsigned int vm_prot_t;
typedef int integer_t;
typedef int natural_t;
typedef unsigned int vm_map_t;

#define KERN_SUCCESS 0

extern mach_port_t mach_task_self(void);
extern kern_return_t task_for_pid(mach_port_t target_tport, int pid, mach_port_t *t);
extern kern_return_t mach_vm_read_overwrite(mach_port_t target_task, mach_vm_address_t address,
    mach_vm_size_t size, mach_vm_address_t data, mach_vm_size_t *outsize);
extern char *mach_error_string(kern_return_t);
extern long write(int, const void*, unsigned long);
extern int getpid(void);

// 原始 syscall 用于退出
#define SYS_write 4
#define SYS_exit 1
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long x16 __asm__("x16") = n;
    register long x0  __asm__("x0")  = a;
    register long x1  __asm__("x1")  = b;
    register long x2  __asm__("x2")  = c;
    register long x3  __asm__("x3")  = d;
    register long x4  __asm__("x4")  = e;
    register long x5  __asm__("x5")  = f;
    __asm__ volatile("svc #0x80\n\t"
                     "b.cc 1f\n\t"
                     "neg x0, x0\n\t"
                     "1:\n\t"
                     : "+r"(x0)
                     : "r"(x16), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

// 简易输出
static char obuf[4096];
static int op;
static void oputs(const char *s) { while (*s && op < 4000) obuf[op++] = *s++; }
static void ohex64(unsigned long long v) {
    char h[] = "0123456789abcdef";
    char buf[20];
    int i;
    buf[0] = '0'; buf[1] = 'x';
    for (i = 0; i < 16; i++) buf[2+i] = h[(v >> ((15-i)*4)) & 0xf];
    buf[18] = 0;
    oputs(buf);
}
static void ohex8(unsigned char v) {
    char h[] = "0123456789abcdef";
    char buf[3]; buf[0] = h[v>>4]; buf[1] = h[v&0xf]; buf[2] = 0;
    oputs(buf);
}
static void odec(long v) {
    char buf[32]; int i = 30; int neg = 0;
    buf[31] = 0;
    if (v < 0) { neg = 1; v = -v; }
    do { buf[i--] = '0' + (v % 10); v /= 10; } while (v && i > 0);
    if (neg) buf[i--] = '-';
    oputs(&buf[i+1]);
}
static void oflush(void) { if (op) { sc(SYS_write, 1, (long)obuf, op, 0, 0, 0); op = 0; } }

// 解析 hex 字符串（无 strtoull）
static unsigned long long parsehex(const char *s) {
    unsigned long long v = 0;
    if (s[0]=='0' && (s[1]=='x'||s[1]=='X')) s += 2;
    while (*s) {
        char c = *s++;
        v <<= 4;
        if (c >= '0' && c <= '9') v |= c - '0';
        else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
    }
    return v;
}
static int parseint(const char *s) {
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v*10 + (*s - '0'); s++; }
    return v;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        oputs("usage: f12readmem <pid> <hex_addr>\n"); oflush();
        return 1;
    }
    int pid = parseint(argv[1]);
    unsigned long long addr = parsehex(argv[2]);
    mach_port_t task = 0;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        oputs("task_for_pid failed: "); oputs(mach_error_string(kr)); oputs("\n"); oflush();
        return 1;
    }
    unsigned char buf[0x200];
    mach_vm_size_t outsize = 0;
    kr = mach_vm_read_overwrite(task, (mach_vm_address_t)addr, 0x200, (mach_vm_address_t)buf, &outsize);
    if (kr != KERN_SUCCESS) {
        oputs("mach_vm_read failed: "); oputs(mach_error_string(kr)); oputs("\n"); oflush();
        return 1;
    }
    oputs("read "); odec((long)outsize); oputs(" bytes @ ");
    ohex64(addr); oputs(":\n");
    int i;
    for (i = 0; i < (int)outsize; i++) {
        if (i % 16 == 0) { oputs("  +"); ohex8((unsigned char)(i>>4)); ohex8((unsigned char)i); oputs(": "); }
        ohex8(buf[i]); oputs(" ");
        if (i % 16 == 15) oputs("\n");
    }
    oputs("\n--- qwords ---\n");
    for (i = 0; i + 8 <= (int)outsize; i += 8) {
        unsigned long long v = 0;
        int j;
        for (j = 0; j < 8; j++) v |= ((unsigned long long)buf[i+j]) << (j*8);
        oputs("  +0x"); ohex8((unsigned char)(i>>8)); ohex8((unsigned char)i); oputs(": ");
        ohex64(v); oputs("\n");
    }
    oflush();
    return 0;
}

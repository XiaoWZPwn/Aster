// f12si.c v2 - fork+exec racoon, 用 wait4 拿 status，再用 sysctl/KERN_PROC 或直接读 crash 判断
// 简化：用 wait4 拿 wstatus，从 wstatus 判断信号；si_addr 需要 siginfo，改用手工探测
typedef unsigned int mach_port_t;

#define SYS_exit 1
#define SYS_write 4
#define SYS_fork 2
#define SYS_execve 59
#define SYS_wait4 7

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

static char obuf[4096];
static int op;
static void oputs(const char *s) { while (*s && op < 4000) obuf[op++] = *s++; }
static void ohex64(unsigned long long v) {
    char h[] = "0123456789abcdef"; char buf[20]; int i;
    buf[0]='0'; buf[1]='x';
    for (i=0;i<16;i++) buf[2+i]=h[(v>>((15-i)*4))&0xf];
    buf[18]=0; oputs(buf);
}
static void odec(long v) {
    char buf[32]; int i=30; int neg=0; buf[31]=0;
    if (v<0){neg=1;v=-v;}
    do { buf[i--]='0'+(v%10); v/=10; } while (v && i>0);
    if (neg) buf[i--]='-';
    oputs(&buf[i+1]);
}
static void oflush(void){ if(op){sc(SYS_write,1,(long)obuf,op,0,0,0); op=0;} }

int main(void) {
    const char *conf = "/etc/racoon/si.conf";
    char *argv[5];
    argv[0] = (char*)"/usr/sbin/racoon";
    argv[1] = (char*)"-F";
    argv[2] = (char*)"-f";
    argv[3] = (char*)conf;
    argv[4] = 0;
    char *envp[1]; envp[0] = 0;

    long pid = sc(SYS_fork, 0,0,0,0,0,0);
    if (pid == 0) {
        sc(SYS_execve, (long)argv[0], (long)argv, (long)envp, 0,0,0);
        sc(SYS_exit, 127,0,0,0,0,0);
    }
    if (pid < 0) { oputs("fork fail\n"); oflush(); return 1; }

    int n = 0;
    for (;;) {
        int status = 0;
        long r = sc(SYS_wait4, -1, (long)&status, 0, 0, 0, 0);
        if (r == -10) continue;
        if (r <= 0) break;
        n++;
        oputs("child pid="); odec(r);
        oputs("  wstatus="); odec(status);
        oputs("  signal="); odec(status & 0x7f);
        oputs("  exit="); odec((status>>8)&0xff);
        oputs("\n");
        if (n >= 8) break;
    }
    if (n == 0) { oputs("no child reaped\n"); }
    oflush();
    return 0;
}

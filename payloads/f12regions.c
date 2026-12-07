// f12regions.c - 遍历进程 vm_region，列出所有内存映射
typedef unsigned int mach_port_t;
typedef unsigned int kern_return_t;
typedef unsigned long long mach_vm_address_t;
typedef unsigned long long mach_vm_size_t;
typedef unsigned int vm_prot_t;
typedef int vm_inherit_t;

#define KERN_SUCCESS 0
extern mach_port_t mach_task_self(void);
extern kern_return_t task_for_pid(mach_port_t target_tport, int pid, mach_port_t *t);
extern kern_return_t mach_vm_region(mach_port_t target_task, mach_vm_address_t *address,
    mach_vm_size_t *size, int *flavor, void *info, unsigned int *count, mach_port_t *object_name);

#define SYS_write 4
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
static char obuf[8192]; static int op;
static void oputs(const char *s) { while (*s && op < 8000) obuf[op++] = *s++; }
static void ohex(unsigned long long v, int n) {
    char h[]="0123456789abcdef"; char b[20]; int i;
    for(i=0;i<n;i++) b[i]=h[(v>>((n-1-i)*4))&0xf]; b[n]=0; oputs(b);
}
static void oflush(void){ if(op){sc(SYS_write,1,(long)obuf,op,0,0,0);op=0;} }
static int parseint(const char *s){int v=0;while(*s>='0'&&*s<='9'){v=v*10+(*s-'0');s++;}return v;}

// vm_region_basic_info_64 的字段顺序: protection, max_protection, inheritance, shared, reserved, offset, behavior, user_wired_count
struct vmi64 {
    unsigned int protection;
    unsigned int max_protection;
    unsigned int inheritance;
    unsigned int shared;
    unsigned int reserved;
    unsigned long long offset;
    unsigned int behavior;
    unsigned short user_wired_count;
};

int main(int argc, char **argv) {
    if (argc < 2) { oputs("usage: f12regions <pid>\n"); oflush(); return 1; }
    int pid = parseint(argv[1]);
    mach_port_t task = 0;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) { oputs("task_for_pid failed\n"); oflush(); return 1; }
    mach_vm_address_t addr = 0;
    int count = 0;
    while (count < 200) {
        mach_vm_size_t size = 0;
        struct vmi64 info;
        unsigned int info_count = 8; // VM_REGION_BASIC_INFO_COUNT_64
        int flavor = 9; // VM_REGION_BASIC_INFO_64
        mach_port_t oname = 0;
        kr = mach_vm_region(task, &addr, &size, &flavor, (void*)&info, &info_count, &oname);
        if (kr != KERN_SUCCESS) break;
        oputs("0x"); ohex(addr, 16); oputs(" - 0x"); ohex(addr+size, 16);
        oputs("  prot="); ohex(info.protection, 1);
        oputs("  size=0x"); ohex(size, 8);
        oputs("\n");
        addr += size;
        count++;
    }
    oputs("total "); { char b[8]; int i=count; int j=7; do{b[j--]='0'+i%10;i/=10;}while(i); oputs(&b[j+1]); }
    oputs(" regions\n"); oflush();
    return 0;
}

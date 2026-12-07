// f12diag.c - 最小诊断：定位 f12gadget SIGKILL 的原因
typedef unsigned int mach_port_t;
typedef unsigned int kern_return_t;
typedef unsigned long long mach_vm_address_t;
typedef unsigned long long mach_vm_size_t;

extern mach_port_t mach_task_self(void);
extern kern_return_t mach_vm_read_overwrite(mach_port_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t*);

#define SYS_write 4
#define SYS_exit 1
#define SYS_shared_region_check_np 294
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
static void w(const char *s) { sc(SYS_write, 1, (long)s, 9, 0, 0, 0); }

int main(int argc, char **argv) {
    // step 1: 直接输出（不经过缓冲）
    sc(SYS_write, 1, "STEP1\n", 6, 0, 0, 0);

    // step 2: 拿 slide
    unsigned long long start_addr = 0;
    long ret = sc(SYS_shared_region_check_np, (long)&start_addr, 0,0,0,0,0);
    sc(SYS_write, 1, "STEP2\n", 6, 0, 0, 0);

    // step 3: mach_task_self
    mach_port_t self = mach_task_self();
    sc(SYS_write, 1, "STEP3\n", 6, 0, 0, 0);

    // step 4: mach_vm_read_overwrite 读自己第一页
    unsigned char buf[0x1000];
    mach_vm_size_t out = 0;
    unsigned long long cache_base = 0x180000000ULL + (start_addr - 0x180000000ULL);
    kern_return_t kr = mach_vm_read_overwrite(self, cache_base, 0x1000, (mach_vm_address_t)buf, &out);
    sc(SYS_write, 1, "STEP4\n", 6, 0, 0, 0);

    sc(SYS_exit, 0, 0, 0, 0, 0, 0);
    return 0;
}

// f12gadget.c - 在 dyld cache 里搜索 Spice stage1 关键 ROP gadget
// 确认 iOS 12.5.8 上 pivot_x21 / BEAST / longjmp 等 gadget 是否存在并定位偏移
typedef unsigned int mach_port_t;
typedef unsigned int kern_return_t;
typedef unsigned long long mach_vm_address_t;
typedef unsigned long long mach_vm_size_t;

#define KERN_SUCCESS 0
extern mach_port_t mach_task_self(void);
extern kern_return_t mach_vm_read_overwrite(mach_port_t target_task, mach_vm_address_t address,
    mach_vm_size_t size, mach_vm_address_t data, mach_vm_size_t *outsize);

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
static char obuf[8192]; static int op;
static void oputs(const char *s) { while (*s && op < 8000) obuf[op++] = *s++; }
static void ohex64(unsigned long long v) {
    char h[] = "0123456789abcdef"; char buf[20]; int i;
    buf[0]='0'; buf[1]='x';
    for (i=0;i<16;i++) buf[2+i]=h[(v>>((15-i)*4))&0xf]; buf[18]=0; oputs(buf);
}
static void odec(long v) {
    char buf[32]; int i=30; int neg=0; buf[31]=0;
    if (v<0){neg=1;v=-v;}
    do { buf[i--]='0'+(v%10); v/=10; } while (v && i>0);
    if (neg) buf[i--]='-';
    oputs(&buf[i+1]);
}
static void oflush(void) { if(op){sc(SYS_write,1,(long)obuf,op,0,0,0); op=0;} }

static int memread(mach_vm_address_t addr, void *dst, mach_vm_size_t sz) {
    mach_vm_size_t out = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(), addr, sz, (mach_vm_address_t)dst, &out);
    if (kr != KERN_SUCCESS) return 1;
    return 0;
}

static unsigned char chunk[0x1000];

// 在 [start,end) 按 4 字节对齐搜索字节模式
static unsigned long long find_pat(unsigned long long start, unsigned long long end,
                                   const unsigned char *pat, int len) {
    unsigned long long p = start & ~0xfffULL;
    while (p + len < end) {
        if (memread(p, chunk, 0x1000)) { p += 0x1000; continue; }
        for (unsigned long long i = 0; i + len <= 0x1000; i += 4) {
            int m = 1;
            for (int j = 0; j < len; j++) { if (chunk[i+j] != pat[j]) { m = 0; break; } }
            if (m) return p + i;
        }
        p += 0x1000;
    }
    return 0;
}

// ---- gadget 字节模式（Spice uland_offsetfinder.m）----
static const unsigned char pat_pivot_x21[] = { // ldr x9,[x9,0x38] 变体（11.3/11.4）
    0xa8,0x06,0x40,0xf9, 0x09,0x01,0x40,0xf9, 0x29,0x1d,0x40,0xf9,
    0xe1,0x03,0x00,0xaa, 0xe0,0x03,0x08,0xaa, 0x20,0x01,0x3f,0xd6
};
static const unsigned char pat_pivot_x21_v50[] = { // ldr x9,[x9,0x50] 变体（11.4.1 之前）
    0xa8,0x06,0x40,0xf9, 0x09,0x01,0x40,0xf9, 0x29,0x29,0x40,0xf9,
    0xe3,0x07,0x40,0xf9, 0xe2,0x03,0x00,0xaa, 0xe0,0x03,0x08,0xaa,
    0xe1,0x03,0x16,0xaa, 0xe4,0x03,0x14,0xaa, 0xe5,0x03,0x13,0xaa,
    0x20,0x01,0x3f,0xd6
};
static const unsigned char pat_beast[] = {
    0xe4,0x03,0x16,0xaa, 0xe5,0x03,0x14,0xaa, 0xe6,0x03,0x15,0xaa, 0xe7,0x03,0x13,0xaa,
    0xe0,0x03,0x1a,0xaa, 0xe1,0x03,0x19,0xaa, 0xe2,0x03,0x18,0xaa, 0xe3,0x03,0x17,0xaa,
    0x60,0x03,0x3f,0xd6,
    0xfd,0x7b,0x47,0xa9, 0xf4,0x4f,0x46,0xa9, 0xf6,0x57,0x45,0xa9, 0xf8,0x5f,0x44,0xa9,
    0xfa,0x67,0x43,0xa9, 0xfc,0x6f,0x42,0xa9, 0xe9,0x23,0x41,0x6d,
    0xff,0x03,0x02,0x91, 0xc0,0x03,0x5f,0xd6
};

// add sp, xN, #0 ; ret  系列（通用栈 pivot）
static const unsigned char pat_addsp_x0[] = {0x1f,0x00,0x00,0x91, 0xc0,0x03,0x5f,0xd6};
static const unsigned char pat_addsp_x1[] = {0x3f,0x00,0x00,0x91, 0xc0,0x03,0x5f,0xd6};
static const unsigned char pat_addsp_x2[] = {0x5f,0x00,0x00,0x91, 0xc0,0x03,0x5f,0xd6};
static const unsigned char pat_addsp_x19[] = {0x7f,0x02,0x00,0x91, 0xc0,0x03,0x5f,0xd6};
static const unsigned char pat_addsp_x20[] = {0x9f,0x02,0x00,0x91, 0xc0,0x03,0x5f,0xd6};
static const unsigned char pat_addsp_x21[] = {0xbf,0x02,0x00,0x91, 0xc0,0x03,0x5f,0xd6};
static const unsigned char pat_addsp_x22[] = {0xdf,0x02,0x00,0x91, 0xc0,0x03,0x5f,0xd6};

// ldr x8,[x0,8]; ldr x9,[x8]; ldr x9,[x9,0x38]; mov x1,x0; mov x0,x8; blr x9 (x0 版 pivot)
static const unsigned char pat_pivot_x0[] = {
    0x08,0x04,0x40,0xf9, 0x09,0x01,0x40,0xf9, 0x29,0x1d,0x40,0xf9,
    0xe1,0x03,0x00,0xaa, 0xe0,0x03,0x08,0xaa, 0x20,0x01,0x3f,0xd6
};

int main(int argc, char **argv) {
    unsigned long long start_addr = 0;
    long ret = sc(SYS_shared_region_check_np, (long)&start_addr, 0,0,0,0,0);
    unsigned long long slide = start_addr - 0x180000000ULL;
    oputs("slide="); ohex64(slide); oputs("\n"); oflush();

    unsigned long long text_base = 0x180000000ULL + slide;
    unsigned long long text_end = text_base + 0x2effc000ULL; // 完整 __TEXT
    oputs("scan from "); ohex64(text_base); oputs("\n"); oflush();

    unsigned long long r;
    r = find_pat(text_base, text_end, pat_pivot_x21, sizeof(pat_pivot_x21));
    oputs("pivot_x21: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_pivot_x0, sizeof(pat_pivot_x0));
    oputs("pivot_x0: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_addsp_x0, sizeof(pat_addsp_x0));
    oputs("add_sp_x0: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_addsp_x1, sizeof(pat_addsp_x1));
    oputs("add_sp_x1: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_addsp_x2, sizeof(pat_addsp_x2));
    oputs("add_sp_x2: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_addsp_x19, sizeof(pat_addsp_x19));
    oputs("add_sp_x19: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_addsp_x20, sizeof(pat_addsp_x20));
    oputs("add_sp_x20: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_addsp_x21, sizeof(pat_addsp_x21));
    oputs("add_sp_x21: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    r = find_pat(text_base, text_end, pat_addsp_x22, sizeof(pat_addsp_x22));
    oputs("add_sp_x22: "); if(r)ohex64(r); else oputs("NF"); oputs("\n"); oflush();

    oputs("done\n"); oflush();
    return 0;
}

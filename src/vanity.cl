// GPU search kernel (see gpu.rs): the walk of ec_walk.rs, with field arithmetic over F_p,
// one Montgomery batch inversion per batch, Keccak-256, and the GLV endomorphism for 6
// candidate addresses per point. BATCH, ITERS and STOP_ON_HIT come from gpu.rs.

#define HALF (BATCH/2)   // points on each side of a batch centre

typedef struct { ulong n[4]; } fe;
typedef struct { fe x, y; } point;
typedef struct { ulong offset; uint which; } Hit;

// p = 2^256 - 2^32 - 977, little-endian limbs.
inline fe fe_p() {
    fe r; r.n[0] = 0xFFFFFFFEFFFFFC2FUL; r.n[1] = 0xFFFFFFFFFFFFFFFFUL;
    r.n[2] = 0xFFFFFFFFFFFFFFFFUL; r.n[3] = 0xFFFFFFFFFFFFFFFFUL; return r;
}

// a + b + *carry -> low 64; *carry := carry out (0/1).
inline ulong addc64(ulong a, ulong b, ulong *carry) {
    ulong s = a + b; ulong c1 = (s < a) ? 1UL : 0UL;
    ulong s2 = s + *carry; ulong c2 = (s2 < s) ? 1UL : 0UL;
    *carry = c1 + c2; return s2;
}
// a - b - *borrow -> low 64; *borrow := borrow out (0/1).
inline ulong subb64(ulong a, ulong b, ulong *borrow) {
    ulong d = a - b; ulong b1 = (a < b) ? 1UL : 0UL;
    ulong d2 = d - *borrow; ulong b2 = (d < *borrow) ? 1UL : 0UL;
    *borrow = b1 + b2; return d2;
}

inline bool fe_is_zero(fe a) { return (a.n[0] | a.n[1] | a.n[2] | a.n[3]) == 0; }

inline fe fe_add(fe a, fe b) {
    fe P = fe_p(); ulong c = 0; fe s;
    for (int i=0;i<4;i++) s.n[i]=addc64(a.n[i],b.n[i],&c);
    ulong br=0; fe t;
    for (int i=0;i<4;i++) t.n[i]=subb64(s.n[i],P.n[i],&br);
    bool use_t = (c==1) || (br==0);
    fe r; for (int i=0;i<4;i++) r.n[i]=use_t?t.n[i]:s.n[i]; return r;
}
inline fe fe_sub(fe a, fe b) {
    fe P = fe_p(); ulong br=0; fe d;
    for (int i=0;i<4;i++) d.n[i]=subb64(a.n[i],b.n[i],&br);
    ulong c=0; fe e;
    for (int i=0;i<4;i++) e.n[i]=addc64(d.n[i],P.n[i],&c);
    bool borrowed=(br!=0);
    fe r; for (int i=0;i<4;i++) r.n[i]=borrowed?e.n[i]:d.n[i]; return r;
}
inline fe fe_neg(fe a) {
    fe z; z.n[0]=z.n[1]=z.n[2]=z.n[3]=0;
    if (fe_is_zero(a)) return z;
    fe P=fe_p(); ulong br=0; fe r;
    for (int i=0;i<4;i++) r.n[i]=subb64(P.n[i],a.n[i],&br); return r;
}

// r = a*b mod p with 32-bit limbs. Each step a_i*b_j + t + carry fits in 64
// bits exactly ((2^32-1)^2 + 2*(2^32-1) = 2^64-1), so it maps onto the GPU's
// 32x32+64 multiply-add with no emulated 64-bit carries (the 64-bit-limb
// version spends most of its instructions on compare/select carry chains).
// Reduction: 2^256 == 2^32 + 977, so the high half H folds in as 977*H + (H << 32).
inline fe fe_mul(fe a, fe b) {
    uint x[8], y[8], t[16];
    for (int i=0;i<4;i++) {
        x[2*i]=(uint)a.n[i]; x[2*i+1]=(uint)(a.n[i]>>32);
        y[2*i]=(uint)b.n[i]; y[2*i+1]=(uint)(b.n[i]>>32);
    }
    for (int k=0;k<16;k++) t[k]=0;
    for (int i=0;i<8;i++) {
        ulong c=0;
        for (int j=0;j<8;j++) {
            ulong v=(ulong)x[i]*y[j] + t[i+j] + c;
            t[i+j]=(uint)v; c=v>>32;
        }
        t[i+8]=(uint)c;
    }
    // Fold 1: s = L + 977*H + (H << 32), as 8 limbs plus a small top word.
    uint s[8]; ulong c=0;
    for (int k=0;k<8;k++) {
        ulong v=(ulong)t[8+k]*977UL + t[k] + c + (k ? t[7+k] : 0U);
        s[k]=(uint)v; c=v>>32;
    }
    ulong top=c + t[15];                 // < 2^34
    // Fold 2: add top*977 + (top << 32), i.e. top*C < 2^67.
    ulong tc=top*977UL;
    ulong v=(ulong)s[0] + (uint)tc;               s[0]=(uint)v; c=v>>32;
    v=(ulong)s[1] + (tc>>32) + (uint)top + c;     s[1]=(uint)v; c=v>>32;
    v=(ulong)s[2] + (top>>32) + c;                s[2]=(uint)v; c=v>>32;
    for (int k=3;k<8;k++) { v=(ulong)s[k] + c; s[k]=(uint)v; c=v>>32; }
    // A carry out of 2^256 here leaves a small value: add C once more (no further carry).
    uint add=c ? 977U : 0U, add1=c ? 1U : 0U;
    v=(ulong)s[0] + add;            s[0]=(uint)v; c=v>>32;
    v=(ulong)s[1] + add1 + c;       s[1]=(uint)v; c=v>>32;
    for (int k=2;k<8;k++) { v=(ulong)s[k] + c; s[k]=(uint)v; c=v>>32; }
    // s < 2^256 < 2p; s >= p  <=>  s + C >= 2^256: keep s + C on carry.
    uint q[8];
    v=(ulong)s[0] + 977U;       q[0]=(uint)v; c=v>>32;
    v=(ulong)s[1] + 1U + c;     q[1]=(uint)v; c=v>>32;
    for (int k=2;k<8;k++) { v=(ulong)s[k] + c; q[k]=(uint)v; c=v>>32; }
    fe r;
    for (int i=0;i<4;i++) {
        uint lo=c ? q[2*i] : s[2*i], hi=c ? q[2*i+1] : s[2*i+1];
        r.n[i]=((ulong)hi<<32) | lo;
    }
    return r;
}
inline fe fe_sqr(fe a) { return fe_mul(a,a); }

inline fe fe_sqr_n(fe a, int k) { fe t=a; for (int i=0;i<k;i++) t=fe_sqr(t); return t; }

// a^(-1) mod p via the libsecp256k1 addition chain.
inline fe fe_inv(fe a) {
    fe x2,x3,x6,x9,x11,x22,x44,x88,x176,x220,x223,t;
    x2=fe_mul(fe_sqr(a),a);
    x3=fe_mul(fe_sqr(x2),a);
    x6=fe_mul(fe_sqr_n(x3,3),x3);
    x9=fe_mul(fe_sqr_n(x6,3),x3);
    x11=fe_mul(fe_sqr_n(x9,2),x2);
    x22=fe_mul(fe_sqr_n(x11,11),x11);
    x44=fe_mul(fe_sqr_n(x22,22),x22);
    x88=fe_mul(fe_sqr_n(x44,44),x44);
    x176=fe_mul(fe_sqr_n(x88,88),x88);
    x220=fe_mul(fe_sqr_n(x176,44),x44);
    x223=fe_mul(fe_sqr_n(x220,3),x3);
    t=fe_mul(fe_sqr_n(x223,23),x22);
    t=fe_mul(fe_sqr_n(t,5),a);
    t=fe_mul(fe_sqr_n(t,3),x2);
    t=fe_mul(fe_sqr_n(t,2),a);
    return t;
}

// r = P + Q given dx_inv = (Q.x - P.x)^-1.
inline point point_add_affine(point P, point Q, fe dx_inv) {
    fe dy=fe_sub(Q.y,P.y);
    fe lam=fe_mul(dy,dx_inv);
    fe lam2=fe_sqr(lam);
    fe x3=fe_sub(fe_sub(lam2,P.x),Q.x);
    fe t=fe_mul(lam,fe_sub(P.x,x3));
    point r; r.x=x3; r.y=fe_sub(t,P.y); return r;
}
// r = P + Q (computes its own inverse).
inline point point_add(point P, point Q) {
    fe dx=fe_sub(Q.x,P.x); return point_add_affine(P,Q,fe_inv(dx));
}

// ---------------- Keccak-256 ----------------

#define ROTL64(x,y) rotate((ulong)(x),(ulong)(y))

inline ulong bswap64(ulong x) {
    x = ((x & 0x00FF00FF00FF00FFUL) << 8) | ((x >> 8) & 0x00FF00FF00FF00FFUL);
    x = ((x & 0x0000FFFF0000FFFFUL) << 16)| ((x >> 16) & 0x0000FFFF0000FFFFUL);
    return (x << 32) | (x >> 32);
}

__constant ulong KECCAK_RC[24] = {
    0x0000000000000001UL,0x0000000000008082UL,0x800000000000808aUL,
    0x8000000080008000UL,0x000000000000808bUL,0x0000000080000001UL,
    0x8000000080008081UL,0x8000000000008009UL,0x000000000000008aUL,
    0x0000000000000088UL,0x0000000080008009UL,0x000000008000000aUL,
    0x000000008000808bUL,0x800000000000008bUL,0x8000000000008089UL,
    0x8000000000008003UL,0x8000000000008002UL,0x8000000000000080UL,
    0x000000000000800aUL,0x800000008000000aUL,0x8000000080008081UL,
    0x8000000000008080UL,0x0000000080000001UL,0x8000000080008008UL};

inline void keccak_f1600(ulong st[25], int nrounds) {
    for (int r=0;r<nrounds;r++) {
        ulong bc0,bc1,bc2,bc3,bc4,t,tmp;
        bc0=st[0]^st[5]^st[10]^st[15]^st[20];
        bc1=st[1]^st[6]^st[11]^st[16]^st[21];
        bc2=st[2]^st[7]^st[12]^st[17]^st[22];
        bc3=st[3]^st[8]^st[13]^st[18]^st[23];
        bc4=st[4]^st[9]^st[14]^st[19]^st[24];
        t=bc4^ROTL64(bc1,1); st[0]^=t;st[5]^=t;st[10]^=t;st[15]^=t;st[20]^=t;
        t=bc0^ROTL64(bc2,1); st[1]^=t;st[6]^=t;st[11]^=t;st[16]^=t;st[21]^=t;
        t=bc1^ROTL64(bc3,1); st[2]^=t;st[7]^=t;st[12]^=t;st[17]^=t;st[22]^=t;
        t=bc2^ROTL64(bc4,1); st[3]^=t;st[8]^=t;st[13]^=t;st[18]^=t;st[23]^=t;
        t=bc3^ROTL64(bc0,1); st[4]^=t;st[9]^=t;st[14]^=t;st[19]^=t;st[24]^=t;
        t=st[1];
        tmp=st[10];st[10]=ROTL64(t,1);t=tmp;   tmp=st[7];st[7]=ROTL64(t,3);t=tmp;
        tmp=st[11];st[11]=ROTL64(t,6);t=tmp;   tmp=st[17];st[17]=ROTL64(t,10);t=tmp;
        tmp=st[18];st[18]=ROTL64(t,15);t=tmp;  tmp=st[3];st[3]=ROTL64(t,21);t=tmp;
        tmp=st[5];st[5]=ROTL64(t,28);t=tmp;    tmp=st[16];st[16]=ROTL64(t,36);t=tmp;
        tmp=st[8];st[8]=ROTL64(t,45);t=tmp;    tmp=st[21];st[21]=ROTL64(t,55);t=tmp;
        tmp=st[24];st[24]=ROTL64(t,2);t=tmp;   tmp=st[4];st[4]=ROTL64(t,14);t=tmp;
        tmp=st[15];st[15]=ROTL64(t,27);t=tmp;  tmp=st[23];st[23]=ROTL64(t,41);t=tmp;
        tmp=st[19];st[19]=ROTL64(t,56);t=tmp;  tmp=st[13];st[13]=ROTL64(t,8);t=tmp;
        tmp=st[12];st[12]=ROTL64(t,25);t=tmp;  tmp=st[2];st[2]=ROTL64(t,43);t=tmp;
        tmp=st[20];st[20]=ROTL64(t,62);t=tmp;  tmp=st[14];st[14]=ROTL64(t,18);t=tmp;
        tmp=st[22];st[22]=ROTL64(t,39);t=tmp;  tmp=st[9];st[9]=ROTL64(t,61);t=tmp;
        tmp=st[6];st[6]=ROTL64(t,20);t=tmp;    st[1]=ROTL64(t,44);
        for (int row=0; row<25; row+=5) {
            bc0=st[row];bc1=st[row+1];bc2=st[row+2];bc3=st[row+3];bc4=st[row+4];
            st[row]  =bc0^((~bc1)&bc2); st[row+1]=bc1^((~bc2)&bc3);
            st[row+2]=bc2^((~bc3)&bc4); st[row+3]=bc3^((~bc4)&bc0);
            st[row+4]=bc4^((~bc0)&bc1);
        }
        st[0]^=KECCAK_RC[r];
    }
}

// Keccak-256( x_be32 || y_be32 ) with the last round pruned to output lanes
// 1..3, which hold the address: top 4 bytes of lane1, then lanes 2 and 3.
inline void keccak256_pubkey_lanes(fe x, fe y, ulong *l1, ulong *l2, ulong *l3) {
    ulong st[25]; for (int i=0;i<25;i++) st[i]=0;
    st[0]=bswap64(x.n[3]); st[1]=bswap64(x.n[2]); st[2]=bswap64(x.n[1]); st[3]=bswap64(x.n[0]);
    st[4]=bswap64(y.n[3]); st[5]=bswap64(y.n[2]); st[6]=bswap64(y.n[1]); st[7]=bswap64(y.n[0]);
    st[8]  ^= 0x0000000000000001UL;
    st[16] ^= 0x8000000000000000UL;
    keccak_f1600(st, 23);
    // Pruned 24th round: address bytes come only from output lanes 1,2,3.
    ulong c0=st[0]^st[5]^st[10]^st[15]^st[20];
    ulong c1=st[1]^st[6]^st[11]^st[16]^st[21];
    ulong c2=st[2]^st[7]^st[12]^st[17]^st[22];
    ulong c3=st[3]^st[8]^st[13]^st[18]^st[23];
    ulong c4=st[4]^st[9]^st[14]^st[19]^st[24];
    ulong d0=c4^ROTL64(c1,1), d1=c0^ROTL64(c2,1), d2=c1^ROTL64(c3,1);
    ulong d3=c2^ROTL64(c4,1), d4=c3^ROTL64(c0,1);
    ulong b0=(st[0]^d0);
    ulong b1=ROTL64(st[6] ^d1,44);
    ulong b2=ROTL64(st[12]^d2,43);
    ulong b3=ROTL64(st[18]^d3,21);
    ulong b4=ROTL64(st[24]^d4,14);
    *l1=b1^((~b2)&b3);
    *l2=b2^((~b3)&b4);
    *l3=b3^((~b4)&b0);
}

inline void lanes_to_addr(uchar *addr20, ulong lane1, ulong lane2, ulong lane3) {
    for (int b=0;b<4;b++) addr20[b]      = (uchar)(lane1 >> (8*(4+b)));
    for (int b=0;b<8;b++) addr20[4+b]    = (uchar)(lane2 >> (8*b));
    for (int b=0;b<8;b++) addr20[12+b]   = (uchar)(lane3 >> (8*b));
}

// Full Keccak of the 40-char lowercase-hex ASCII address (for EIP-55).
inline void keccak256_hexaddr(uchar *hash32, const uchar *addr20) {
    ulong st[25]; for (int i=0;i<25;i++) st[i]=0;
    for (int i=0;i<40;i++) {
        int b=i>>1;
        uchar nib=(i&1)?(addr20[b]&0xF):(addr20[b]>>4);
        uchar ch=nib<10?(uchar)('0'+nib):(uchar)('a'+nib-10);
        st[i>>3] |= (ulong)ch << (8*(i&7));
    }
    st[5]  ^= 0x0000000000000001UL;
    st[16] ^= 0x8000000000000000UL;
    keccak_f1600(st, 24);
    for (int k=0;k<32;k++) hash32[k]=(uchar)(st[k>>3] >> (8*(k&7)));
}

// ---------------- matching ----------------

// Bit i of case_mask: address digit i is a letter whose case is given, upper if case_up has it.
inline bool case_matches(const uchar *addr, ulong case_mask, ulong case_up) {
    uchar h[32]; keccak256_hexaddr(h, addr);
    ulong up=0;
    for (int i=0;i<40;i++) up |= (ulong)((h[i>>1] >> ((i&1) ? 3 : 7)) & 1) << i;
    return ((up ^ case_up) & case_mask) == 0;
}

// Pattern as address bytes 0..3, 4..11 and 12..19 (little-endian words, like the Keccak
// lanes they come from), plus the letter case.
typedef struct { ulong want[3], mask[3], case_mask, case_up; } Pattern;

inline void hash_consider(fe x, fe y, const Pattern *p, ulong off, uint which,
                          __global Hit *hits, volatile __global int *hit_count) {
    ulong l1, l2, l3;
    keccak256_pubkey_lanes(x, y, &l1, &l2, &l3);
    if ((((l1>>32) & p->mask[0]) ^ p->want[0]) | ((l2 & p->mask[1]) ^ p->want[1])
        | ((l3 & p->mask[2]) ^ p->want[2])) return;
    if (p->case_mask) {
        uchar a[20];
        lanes_to_addr(a, l1, l2, l3);
        if (!case_matches(a, p->case_mask, p->case_up)) return;
    }
    int idx=atomic_inc(hit_count);
    if (idx<MAX_HITS) { hits[idx].offset=off; hits[idx].which=which; }
}

// GLV beta (cube root of 1 mod p): phi((x,y)) = (beta*x, y).
inline fe beta_fe() {
    fe r; r.n[0]=0xC1396C28719501EEUL; r.n[1]=0x9CF0497512F58995UL;
    r.n[2]=0x6E64479EAC3434E9UL; r.n[3]=0x7AE96A2B657C0710UL; return r;
}

__kernel void vanity_kernel(
    __global const point *block_base,   // first batch centre of each group
    __global const point *table,
    __global const point *thread_off,   // per-local-id offset (entry 0 unused)
    __global Hit *hits,
    volatile __global int *hit_count,
    volatile __global uint *progress,   // points walked so far
    Pattern pattern)
{
    int gid = get_global_id(0);
    int lid = get_local_id(0);
    int grp = get_group_id(0);

    point cur = block_base[grp];
    if (lid != 0) cur = point_add(cur, thread_off[lid]);
    const fe BETA = beta_fe();
    fe dinv[HALF];

    for (int b=0;b<ITERS && !(STOP_ON_HIT && *hit_count);b++) {
        // cur is the batch centre C. C + jG and C - jG share the inverse of
        // table[j-1].x - C.x, so HALF inverses cover BATCH points. One more
        // (ds) steps to the next centre, C + BATCH*G.
        dinv[0]=fe_sub(table[0].x, cur.x);
        for (int i=1;i<HALF;i++) dinv[i]=fe_mul(dinv[i-1], fe_sub(table[i].x, cur.x));
        fe ds=fe_sub(table[BATCH-1].x, cur.x);
        fe all=fe_mul(dinv[HALF-1], ds);
        if (fe_is_zero(all)) { cur=point_add(cur, table[BATCH-1]); continue; }
        fe u=fe_inv(all);
        point next=point_add_affine(cur, table[BATCH-1], fe_mul(dinv[HALF-1], u));
        u=fe_mul(u, ds);

        ulong mid=(ulong)gid*ITERS*BATCH + (ulong)b*BATCH + HALF;   // offset of C
        for (int i=HALF-1;i>=0;i--) {
            point q=table[i];
            fe inv=u;
            if (i) { inv=fe_mul(dinv[i-1], u); u=fe_mul(u, fe_sub(q.x, cur.x)); }
            for (int s=0;s<2;s++) {
                point pj; ulong off;
                // C - HALF*G is the previous batch's last point: hash C instead.
                if (s && i==HALF-1) { pj=cur; off=mid; }
                else { pj=point_add_affine(cur, q, inv); off=s ? mid-(i+1) : mid+(i+1); }
                q.y=fe_neg(q.y);
                fe negy=fe_neg(pj.y);
                fe bx=fe_mul(pj.x, BETA);
                fe b2x=fe_neg(fe_add(pj.x, bx));   // 1 + beta + beta^2 == 0
                for (uint w=0;w<6;w++)
                    hash_consider(w<2 ? pj.x : (w<4 ? bx : b2x), (w&1) ? negy : pj.y,
                                  &pattern, off, w, hits, hit_count);
            }
        }
        cur=next;
        if (lid==0) atomic_add(progress, (uint)get_local_size(0) * BATCH);
    }
}

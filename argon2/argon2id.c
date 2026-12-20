/*
 * Argon2id (RFC 9106, version 0x13) with BLAKE2b (RFC 7693), for Vault Lock.
 *
 * Compiled to WebAssembly by build.sh; main.js embeds the result (ARGON2_WASM_B64) and checks, before
 * using it, that the module imports nothing (it can only compute: no files, no network, no clock) and
 * that it gives the official RFC 9106 test vector. The same algorithm is also written in plain
 * JavaScript in main.js (argon2idJs), used when WebAssembly is not available.
 *
 * Freestanding C: no libc. The caller provides all memory (inputs, output and the m KiB of blocks)
 * inside the module's linear memory and wipes it afterwards.
 *
 * Section numbers (§) refer to RFC 9106.
 */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

/* the compiler may emit calls to these two: defined here so the module needs nothing from outside */
void *memset(void *dst, int c, unsigned long n) {
  volatile u8 *p = (volatile u8 *)dst;
  while (n--) *p++ = (u8)c;
  return dst;
}
void *memcpy(void *dst, const void *src, unsigned long n) {
  volatile u8 *p = (volatile u8 *)dst;
  const volatile u8 *q = (const volatile u8 *)src;
  while (n--) *p++ = *q++;
  return dst;
}

static u64 load64(const u8 *p) {
  return (u64)p[0] | ((u64)p[1] << 8) | ((u64)p[2] << 16) | ((u64)p[3] << 24) |
         ((u64)p[4] << 32) | ((u64)p[5] << 40) | ((u64)p[6] << 48) | ((u64)p[7] << 56);
}
static void store64(u8 *p, u64 v) {
  for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (8 * i));
}
static void store32(u8 *p, u32 v) {
  for (int i = 0; i < 4; i++) p[i] = (u8)(v >> (8 * i));
}
static u64 rotr64(u64 x, u32 n) { return (x >> n) | (x << (64 - n)); }

/* ------------------------------------------------------------------ BLAKE2b (RFC 7693) */
static const u64 B2_IV[8] = {
  0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
  0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};
static const u8 B2_SIGMA[12][16] = {
  { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
  { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
  { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
  { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
  { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
  { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
  { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
  { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
  { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
  { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
  { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
  { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
};

typedef struct {
  u64 h[8];
  u64 t0, t1;   /* bytes compressed so far */
  u8 buf[128];  /* block being filled */
  u32 n;        /* bytes in buf */
  u32 outlen;
} blake2b;

#define B2G(a, b, c, d, x, y)                     \
  do {                                            \
    v[a] = v[a] + v[b] + (x);                     \
    v[d] = rotr64(v[d] ^ v[a], 32);               \
    v[c] = v[c] + v[d];                           \
    v[b] = rotr64(v[b] ^ v[c], 24);               \
    v[a] = v[a] + v[b] + (y);                     \
    v[d] = rotr64(v[d] ^ v[a], 16);               \
    v[c] = v[c] + v[d];                           \
    v[b] = rotr64(v[b] ^ v[c], 63);               \
  } while (0)

static void b2_compress(blake2b *s, int last) {
  u64 m[16], v[16];
  for (int i = 0; i < 16; i++) m[i] = load64(s->buf + 8 * i);
  for (int i = 0; i < 8; i++) { v[i] = s->h[i]; v[i + 8] = B2_IV[i]; }
  v[12] ^= s->t0;
  v[13] ^= s->t1;
  if (last) v[14] = ~v[14];
  for (int r = 0; r < 12; r++) {
    const u8 *g = B2_SIGMA[r];
    B2G(0, 4, 8, 12, m[g[0]], m[g[1]]);
    B2G(1, 5, 9, 13, m[g[2]], m[g[3]]);
    B2G(2, 6, 10, 14, m[g[4]], m[g[5]]);
    B2G(3, 7, 11, 15, m[g[6]], m[g[7]]);
    B2G(0, 5, 10, 15, m[g[8]], m[g[9]]);
    B2G(1, 6, 11, 12, m[g[10]], m[g[11]]);
    B2G(2, 7, 8, 13, m[g[12]], m[g[13]]);
    B2G(3, 4, 9, 14, m[g[14]], m[g[15]]);
  }
  for (int i = 0; i < 8; i++) s->h[i] ^= v[i] ^ v[i + 8];
}

static void b2_init(blake2b *s, u32 outlen) { /* unkeyed, outlen 1..64 */
  for (int i = 0; i < 8; i++) s->h[i] = B2_IV[i];
  s->h[0] ^= 0x01010000ULL ^ outlen;
  s->t0 = s->t1 = 0;
  s->n = 0;
  s->outlen = outlen;
}

static void b2_update(blake2b *s, const u8 *in, u32 len) {
  while (len) {
    if (s->n == 128) { /* the buffer is compressed only when more input follows */
      s->t0 += 128;
      if (s->t0 < 128) s->t1++;
      b2_compress(s, 0);
      s->n = 0;
    }
    s->buf[s->n++] = *in++;
    len--;
  }
}

static void b2_final(blake2b *s, u8 *out) {
  u8 full[64];
  s->t0 += s->n;
  if (s->t0 < s->n) s->t1++;
  while (s->n < 128) s->buf[s->n++] = 0;
  b2_compress(s, 1);
  for (int i = 0; i < 8; i++) store64(full + 8 * i, s->h[i]);
  for (u32 i = 0; i < s->outlen; i++) out[i] = full[i];
}

static void b2_u32(blake2b *s, u32 v) {
  u8 b[4];
  store32(b, v);
  b2_update(s, b, 4);
}

/* H' (§3.3): variable-length hash of (in1 || in2), output of outlen bytes */
static void hprime(u8 *out, u32 outlen, const u8 *in1, u32 len1, const u8 *in2, u32 len2) {
  blake2b s;
  if (outlen <= 64) {
    b2_init(&s, outlen);
    b2_u32(&s, outlen);
    b2_update(&s, in1, len1);
    b2_update(&s, in2, len2);
    b2_final(&s, out);
    return;
  }
  u8 v[64];
  b2_init(&s, 64);
  b2_u32(&s, outlen);
  b2_update(&s, in1, len1);
  b2_update(&s, in2, len2);
  b2_final(&s, v);
  u32 pos = 0;
  for (int i = 0; i < 32; i++) out[pos++] = v[i];
  u32 rem = outlen - 32;
  while (rem > 64) {
    b2_init(&s, 64);
    b2_update(&s, v, 64);
    b2_final(&s, v);
    for (int i = 0; i < 32; i++) out[pos++] = v[i];
    rem -= 32;
  }
  b2_init(&s, rem);
  b2_update(&s, v, 64);
  b2_final(&s, out + pos);
}

/* ------------------------------------------------------------------ compression function G (§3.5, §3.6) */
#define QWORDS 128 /* a 1024-byte block as 64-bit words */

static u64 blamka(u64 x, u64 y) { return x + y + 2 * (u64)(u32)x * (u64)(u32)y; }

#define GB(a, b, c, d)                  \
  do {                                  \
    a = blamka(a, b);                   \
    d = rotr64(d ^ a, 32);              \
    c = blamka(c, d);                   \
    b = rotr64(b ^ c, 24);              \
    a = blamka(a, b);                   \
    d = rotr64(d ^ a, 16);              \
    c = blamka(c, d);                   \
    b = rotr64(b ^ c, 63);              \
  } while (0)

/* the permutation P on 16 words (eight 16-byte registers) */
#define PERM(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15) \
  do {                                                                            \
    GB(v0, v4, v8, v12);                                                          \
    GB(v1, v5, v9, v13);                                                          \
    GB(v2, v6, v10, v14);                                                         \
    GB(v3, v7, v11, v15);                                                         \
    GB(v0, v5, v10, v15);                                                         \
    GB(v1, v6, v11, v12);                                                         \
    GB(v2, v7, v8, v13);                                                          \
    GB(v3, v4, v9, v14);                                                          \
  } while (0)

/* next = G(prev, ref), XORed into next when withXor (passes after the first, version 0x13) */
static void fill_block(const u64 *prev, const u64 *ref, u64 *next, int withXor) {
  u64 R[QWORDS], Z[QWORDS];
  for (int i = 0; i < QWORDS; i++) {
    R[i] = prev[i] ^ ref[i];
    Z[i] = withXor ? R[i] ^ next[i] : R[i];
  }
  for (int i = 0; i < 8; i++) { /* rows: registers 8i .. 8i+7 = words 16i .. 16i+15 */
    u64 *w = R + 16 * i;
    PERM(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]);
  }
  for (int i = 0; i < 8; i++) { /* columns: registers i, i+8, ..., i+56 */
    u64 *w = R + 2 * i;
    PERM(w[0], w[1], w[16], w[17], w[32], w[33], w[48], w[49], w[64], w[65], w[80], w[81], w[96], w[97], w[112], w[113]);
  }
  for (int i = 0; i < QWORDS; i++) next[i] = Z[i] ^ R[i];
}

/* ------------------------------------------------------------------ Argon2id (§3.2, §3.4) */
/* Returns 0 on success. mem: m' * 1024 bytes for the blocks (m' = 4p * floor(max(m, 8p) / 4p)). */
__attribute__((export_name("argon2id_hash")))
int argon2id_hash(u32 t, u32 m, u32 p, const u8 *pwd, u32 pwdlen, const u8 *salt, u32 saltlen,
                  const u8 *key, u32 keylen, const u8 *ad, u32 adlen, u8 *out, u32 outlen, u8 *mem) {
  if (t < 1 || p < 1 || p > 0xFFFFFF || outlen < 4 || saltlen < 8 || !mem) return -1;
  u32 mm = m < 8 * p ? 8 * p : m;
  u32 mprime = (mm / (4 * p)) * 4 * p;   /* m' */
  u32 q = mprime / p;                    /* lane length (columns) */
  u32 seg = q / 4;                       /* segment length */
  u64 *B = (u64 *)mem;

  /* H0 (§3.2, step 1), then the first two blocks of every lane */
  u8 h0[72];
  blake2b s;
  b2_init(&s, 64);
  b2_u32(&s, p);
  b2_u32(&s, outlen);
  b2_u32(&s, m);
  b2_u32(&s, t);
  b2_u32(&s, 0x13);
  b2_u32(&s, 2); /* y = 2: Argon2id */
  b2_u32(&s, pwdlen);
  b2_update(&s, pwd, pwdlen);
  b2_u32(&s, saltlen);
  b2_update(&s, salt, saltlen);
  b2_u32(&s, keylen);
  b2_update(&s, key, keylen);
  b2_u32(&s, adlen);
  b2_update(&s, ad, adlen);
  b2_final(&s, h0);
  u8 blk[1024];
  for (u32 l = 0; l < p; l++) {
    for (u32 j = 0; j < 2; j++) {
      u8 tail[8];
      store32(tail, j);
      store32(tail + 4, l);
      hprime(blk, 1024, h0, 64, tail, 8);
      u64 *dst = B + (u64)(l * q + j) * QWORDS;
      for (int i = 0; i < QWORDS; i++) dst[i] = load64(blk + 8 * i);
    }
  }

  u64 zero[QWORDS], input[QWORDS], addr[QWORDS];
  for (int i = 0; i < QWORDS; i++) zero[i] = 0;

  for (u32 r = 0; r < t; r++) {
    for (u32 sl = 0; sl < 4; sl++) {
      for (u32 l = 0; l < p; l++) {
        int indep = (r == 0 && sl < 2); /* Argon2id: data-independent in the first half of the first pass */
        if (indep) {
          for (int i = 0; i < QWORDS; i++) input[i] = 0;
          input[0] = r;
          input[1] = l;
          input[2] = sl;
          input[3] = mprime;
          input[4] = t;
          input[5] = 2;
        }
        u32 start = 0;
        if (r == 0 && sl == 0) {
          start = 2;
          if (indep) { /* first address block */
            input[6]++;
            fill_block(zero, input, addr, 0);
            fill_block(zero, addr, addr, 0);
          }
        }
        for (u32 i = start; i < seg; i++) {
          u32 cur = l * q + sl * seg + i;
          u32 prev = (cur % q == 0) ? cur + q - 1 : cur - 1;
          u64 rnd;
          if (indep) {
            if (i % 128 == 0) { /* next address block (§3.4.1.2) */
              input[6]++;
              fill_block(zero, input, addr, 0);
              fill_block(zero, addr, addr, 0);
            }
            rnd = addr[i % 128];
          } else {
            rnd = B[(u64)prev * QWORDS];
          }
          u32 j1 = (u32)rnd;
          u32 j2 = (u32)(rnd >> 32);
          u32 refl = (r == 0 && sl == 0) ? l : j2 % p;
          int same = (refl == l);
          /* the blocks this one may reference (§3.4.1.2) */
          u32 area;
          if (r == 0) {
            if (sl == 0) area = i - 1;
            else if (same) area = sl * seg + i - 1;
            else area = sl * seg - (i == 0 ? 1 : 0);
          } else if (same) {
            area = q - seg + i - 1;
          } else {
            area = q - seg - (i == 0 ? 1 : 0);
          }
          u64 x = ((u64)j1 * (u64)j1) >> 32;
          u64 y = ((u64)area * x) >> 32;
          u32 z = area - 1 - (u32)y;
          u32 startPos = (r == 0 || sl == 3) ? 0 : (sl + 1) * seg;
          u32 refi = (u32)(((u64)startPos + z) % q);
          fill_block(B + (u64)prev * QWORDS, B + (u64)(refl * q + refi) * QWORDS, B + (u64)cur * QWORDS, r != 0);
        }
      }
    }
  }

  /* final block: XOR of the last column, then H' (§3.2, steps 7-8) */
  u64 C[QWORDS];
  for (int i = 0; i < QWORDS; i++) C[i] = B[(u64)(q - 1) * QWORDS + i];
  for (u32 l = 1; l < p; l++)
    for (int i = 0; i < QWORDS; i++) C[i] ^= B[(u64)(l * q + q - 1) * QWORDS + i];
  for (int i = 0; i < QWORDS; i++) store64(blk + 8 * i, C[i]);
  hprime(out, outlen, blk, 1024, (const u8 *)0, 0);
  return 0;
}

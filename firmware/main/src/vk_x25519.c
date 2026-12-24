/*
 * Constant-time RFC 7748 X25519 Montgomery ladder (Curve25519).
 * Based on the public-domain TweetNaCl field arithmetic (Bernstein et al.).
 * Eliminates Mbed TLS 2.x/3.x/4.x Curve25519 API differences and guarantees
 * canonical 32-byte little-endian RFC 7748 inputs and outputs.
 */

#include "vk_x25519.h"
#include "vk_crypto.h"
#include <string.h>

typedef int64_t gf[16];

static const gf _121665 = {0xDB41, 1};

static void car25519(gf o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += 65536LL;
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536LL;
    }
}

static void sel25519(gf p, gf q, int b)
{
    int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void unpack25519(gf o, const uint8_t *n)
{
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] + b[i];
    }
}

static void Z(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] - b[i];
    }
}

static void M(gf o, const gf a, const gf b)
{
    int64_t t[31] = {0};
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; i++) {
        o[i] = t[i];
    }
    car25519(o);
    car25519(o);
    vk_crypto_zeroize(t, sizeof(t));
}

static void S(gf o, const gf a)
{
    M(o, a, a);
}

static void inv25519(gf o, const gf i)
{
    gf c;
    for (int a = 0; a < 16; a++) {
        c[a] = i[a];
    }
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4) {
            M(c, c, i);
        }
    }
    for (int a = 0; a < 16; a++) {
        o[a] = c[a];
    }
    vk_crypto_zeroize(c, sizeof(c));
}

static void pack25519(uint8_t *o, const gf n)
{
    gf m, t;
    for (int i = 0; i < 16; i++) {
        t[i] = n[i];
    }
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
    vk_crypto_zeroize(m, sizeof(m));
    vk_crypto_zeroize(t, sizeof(t));
}

static void x25519_scalarmult(uint8_t *q, const uint8_t *n, const uint8_t *p)
{
    uint8_t z[32];
    gf x;
    gf a = {0}, b = {0}, c = {0}, d = {0}, e = {0}, f = {0};

    memcpy(z, n, 32);
    /* RFC 7748 clamping */
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    unpack25519(x, p);
    for (int i = 0; i < 16; i++) {
        b[i] = x[i];
    }
    a[0] = 1;
    d[0] = 1;

    for (int i = 254; i >= 0; i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, _121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }

    inv25519(c, c);
    M(a, a, c);
    pack25519(q, a);

    vk_crypto_zeroize(z, sizeof(z));
    vk_crypto_zeroize(x, sizeof(x));
    vk_crypto_zeroize(a, sizeof(a));
    vk_crypto_zeroize(b, sizeof(b));
    vk_crypto_zeroize(c, sizeof(c));
    vk_crypto_zeroize(d, sizeof(d));
    vk_crypto_zeroize(e, sizeof(e));
    vk_crypto_zeroize(f, sizeof(f));
}

void vk_x25519_keypair(uint8_t out_pub[32], uint8_t out_priv[32])
{
    static const uint8_t basepoint[32] = {9};
    vk_crypto_random(out_priv, 32);
    out_priv[0] &= 248;
    out_priv[31] &= 127;
    out_priv[31] |= 64;
    x25519_scalarmult(out_pub, out_priv, basepoint);
}

bool vk_x25519_shared_secret(uint8_t out_shared[32],
                             const uint8_t local_priv[32],
                             const uint8_t peer_pub[32])
{
    x25519_scalarmult(out_shared, local_priv, peer_pub);

    /* Reject all-zero output (low-order / small-subgroup peer points per RFC 7748) */
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) {
        acc |= out_shared[i];
    }
    if (acc == 0) {
        vk_crypto_zeroize(out_shared, 32);
        return false;
    }
    return true;
}

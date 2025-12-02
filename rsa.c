#include "rsa.h"
#include <stdlib.h>
#include <time.h>

unsigned long long mulmod(unsigned long long a, unsigned long long b, unsigned long long mod) {
    unsigned long long result = 0;
    a %= mod;

    while (b > 0) {
        if (b & 1)
            result = (result + a) % mod;

        a = (a * 2) % mod;
        b >>= 1;
    }
    return result;
}

unsigned long long modexp(unsigned long long base, unsigned long long exp, unsigned long long mod) {
    unsigned long long result = 1;
    base %= mod;

    while (exp > 0) {
        if (exp & 1)
            result = mulmod(result, base, mod);

        base = mulmod(base, base, mod);
        exp >>= 1;
    }

    return result;
}

static long long egcd(long long a, long long b, long long *x, long long *y) {
    if (a == 0) {
        *x = 0;
        *y = 1;
        return b;
    }
    long long x1, y1;
    long long gcd = egcd(b % a, a, &x1, &y1);

    *x = y1 - (b / a) * x1;
    *y = x1;
    return gcd;
}

static long long modinv(long long a, long long m) {
    long long x, y;
    long long g = egcd(a, m, &x, &y);
    if (g != 1)
        return -1;
    return (x % m + m) % m;
}

void rsa_generate_keys(rsa_keypair_t *kp) {
    uint64_t p = 61;
    uint64_t q = 53;

    kp->n = p * q;
    uint64_t phi = (p - 1) * (q - 1);

    kp->e = 17;
    kp->d = modinv(kp->e, phi);
}

uint64_t rsa_encrypt_byte(uint8_t m, const rsa_keypair_t *kp) {
    return modexp((uint64_t)m, kp->e, kp->n);
}

uint8_t rsa_decrypt_byte(uint64_t c, const rsa_keypair_t *kp) {
    return (uint8_t)modexp(c, kp->d, kp->n);
}

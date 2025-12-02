#ifndef RSA_H
#define RSA_H

#include <stdint.h>

typedef struct {
    uint64_t n;
    uint64_t e;
    uint64_t d;
} rsa_keypair_t;

/* Gera um par de chaves RSA
void rsa_generate_keys(rsa_keypair_t *kp);

/* encripta um byte (0..255) -> retorna uint64_t cipher */
uint64_t rsa_encrypt_byte(uint8_t m, const rsa_keypair_t *kp);

/* decripta um uint64_t cipher -> retorna byte */
uint8_t rsa_decrypt_byte(uint64_t c, const rsa_keypair_t *kp);

#endif

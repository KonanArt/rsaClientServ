#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "rsa.h"

#pragma comment(lib, "Ws2_32.lib")

#define DEFAULT_PORT "5555"
#define BUF_SIZE 8192

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Uso: %s <ip-servidor>\n", argv[0]);
        return 1;
    }
    const char *server_ip = argv[1];

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) {
        printf("WSAStartup failed\n");
        return 1;
    }

    struct addrinfo hints, *res = NULL;
    ZeroMemory(&hints, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(server_ip, DEFAULT_PORT, &hints, &res) != 0) {
        printf("getaddrinfo falhou\n");
        WSACleanup();
        return 1;
    }

    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        printf("socket() falhou\n");
        freeaddrinfo(res);
        WSACleanup();
        return 1;
    }

    if (connect(s, res->ai_addr, (int)res->ai_addrlen) == SOCKET_ERROR) {
        printf("connect falhou\n");
        closesocket(s);
        freeaddrinfo(res);
        WSACleanup();
        return 1;
    }
    freeaddrinfo(res);

    rsa_keypair_t kp;
    rsa_generate_keys(&kp);
    printf("Usando chave pública (n=%llu, e=%llu) para encriptar.\n",
           (unsigned long long)kp.n, (unsigned long long)kp.e);

    char input[1024];
    printf("Digite a mensagem a ser enviada (max 1000 chars):\n> ");
    if (!fgets(input, sizeof(input), stdin)) {
        printf("Erro lendo entrada\n");
        closesocket(s);
        WSACleanup();
        return 1;
    }

    size_t L = strlen(input);
    if (L > 0 && input[L-1] == '\n') input[L-1] = '\0';

    char outbuf[BUF_SIZE];
    outbuf[0] = '\0';
    size_t pos = 0;
    for (size_t i = 0; i < strlen(input); ++i) {
        uint8_t b = (uint8_t)input[i];
        uint64_t c = rsa_encrypt_byte(b, &kp);
        char num[64];
        int written = snprintf(num, sizeof(num), "%llu", (unsigned long long)c);
        if (pos + written + 2 >= sizeof(outbuf)) break;
        if (pos != 0) {
            outbuf[pos++] = ' ';
        }
        memcpy(outbuf + pos, num, written);
        pos += written;
    }
    outbuf[pos++] = '\n';
    outbuf[pos] = '\0';

    printf("Enviando (criptografado): %s", outbuf);
    send(s, outbuf, (int)strlen(outbuf), 0);

    char rcv[512];
    int r = recv(s, rcv, sizeof(rcv)-1, 0);
    if (r > 0) {
        rcv[r] = '\0';
        printf("Servidor respondeu: %s\n", rcv);
    } else {
        printf("Nenhuma resposta do servidor.\n");
    }

    closesocket(s);
    WSACleanup();
    return 0;
}

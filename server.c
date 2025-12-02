

#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "rsa.h"


#pragma comment(lib, "Ws2_32.lib")

#define DEFAULT_PORT "5555"
#define BACKLOG 5
#define BUF_SIZE 8192

int main(void) {
    WSADATA wsa;
    int rv = WSAStartup(MAKEWORD(2,2), &wsa);
    if (rv != 0) {
        printf("WSAStartup failed: %d\n", rv);
        return 1;
    }

    struct addrinfo hints, *res;
    ZeroMemory(&hints, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    if (getaddrinfo(NULL, DEFAULT_PORT, &hints, &res) != 0) {
        printf("getaddrinfo failed\n");
        WSACleanup();
        return 1;
    }

    SOCKET listen_sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (listen_sock == INVALID_SOCKET) {
        printf("socket() failed\n");
        freeaddrinfo(res);
        WSACleanup();
        return 1;
    }

    int yes = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));

    if (bind(listen_sock, res->ai_addr, (int)res->ai_addrlen) == SOCKET_ERROR) {
        printf("bind failed\n");
        closesocket(listen_sock);
        freeaddrinfo(res);
        WSACleanup();
        return 1;
    }
    freeaddrinfo(res);

    if (listen(listen_sock, BACKLOG) == SOCKET_ERROR) {
        printf("listen failed\n");
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    printf("Servidor ouvindo na porta %s ...\n", DEFAULT_PORT);

    rsa_keypair_t kp;
    rsa_generate_keys(&kp);
    printf("Servidor: chave privada gerada (n=%llu, d=%llu)\n", (unsigned long long)kp.n, (unsigned long long)kp.d);
    printf("Servidor: chave publica (n=%llu, e=%llu)\n", (unsigned long long)kp.n, (unsigned long long)kp.e);

    while (1) {
        SOCKET client = accept(listen_sock, NULL, NULL);
        if (client == INVALID_SOCKET) {
            printf("accept falhou\n");
            break;
        }
        printf("Cliente conectado. Aguardando dados...\n");

        char buf[BUF_SIZE];
        int total = 0;
        int len;
        while ((len = recv(client, buf + total, BUF_SIZE - total - 1, 0)) > 0) {
            total += len;
            buf[total] = '\0';
            if (strchr(buf, '\n')) break;
            if (total >= BUF_SIZE - 2) break;
        }
        if (len <= 0) {
            printf("recv erro ou cliente desconectou\n");
            closesocket(client);
            continue;
        }

        buf[total] = '\0';
        printf("Recebido (criptografado): %s\n", buf);

        char *saveptr;
        char *tok = strtok_r(buf, " \t\r\n", &saveptr);
        char plaintext[BUF_SIZE];
        int ppos = 0;
        while (tok) {
            unsigned long long c = strtoull(tok, NULL, 10);
            uint8_t m = rsa_decrypt_byte((uint64_t)c, &kp);
            plaintext[ppos++] = (char)m;
            tok = strtok_r(NULL, " \t\r\n", &saveptr);
        }
        plaintext[ppos] = '\0';

        printf("Mensagem decifrada: %s\n", plaintext);

        const char *ack = "Mensagem recebida e decifrada no servidor.\n";
        send(client, ack, (int)strlen(ack), 0);

        closesocket(client);
        printf("Cliente desconectado.\n\n");
    }

    closesocket(listen_sock);
    WSACleanup();
    return 0;
}

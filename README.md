# Cliente-Servidor RSA em C (Windows, Winsock) - Exemplo didático

## O que é
Aplicação simples cliente/servidor que trocam mensagens criptografadas com RSA. 
- O **cliente** lê uma linha de texto, encripta cada caractere (byte) usando RSA e envia uma sequência de números ao servidor.
- O **servidor** lê a sequência de números, decifra cada número para recuperar os bytes e exibe a mensagem.

**Atenção**: Implementação didática. O RSA aqui é simplificado (byte-a-byte, primos fixos) e **não** é segura para uso real.

## Arquivos
- `rsa.h` / `rsa.c` — implementa operações RSA (gera chaves didáticas, encripta/decripta bytes)
- `server.c` — servidor Winsock que aceita conexão, recebe texto criptografado, decifra e mostra.
- `client.c` — cliente Winsock que encripta mensagem e envia.
- `README.md` — este arquivo.

## Como compilar (Windows)

### Usando MinGW (GCC)
Abra o prompt onde os arquivos estão e execute:

gcc -o server.exe server.c rsa.c -lws2_32
gcc -o client.exe client.c rsa.c -lws2_32

### Usando MSVC (Developer Command Prompt)

cl server.c rsa.c ws2_32.lib
cl client.c rsa.c ws2_32.lib


## Como executar
1. Inicie o servidor:

server.exe

O servidor escutará na porta `5555`.

2. No cliente, execute:

client.exe 127.0.0.1

Digite a mensagem, pressione Enter — o cliente encriptará e enviará.

O servidor exibirá a mensagem decifrada.

## Observações
- Em um cenário real: o servidor gera o par de chaves, **envia apenas a chave pública (n,e)** ao cliente; o cliente usa essa chave para cifrar. Aqui, por simplicidade, ambos geram chaves iguais (mesma rotina) para permitir o teste sem troca real de chaves.
- Para melhorar: trocar geração de chaves por envio real da chave pública do servidor; usar enumeração de blocos maiores; usar bibliotecas de big-integer (OpenSSL, libgcrypt, etc) para chaves seguras.

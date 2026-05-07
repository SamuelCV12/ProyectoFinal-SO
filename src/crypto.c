// ============================================================================
// crypto.c - Módulo de Criptografía Simétrica para EDTX
// ============================================================================
// Implementa un cifrado de bloque SPN (Substitution-Permutation Network)
// operando en modo CBC (Cipher Block Chaining) con padding PKCS7.
//
// Arquitectura del cifrado por bloque (16 bytes):
//   Por cada ronda (10 rondas):
//     1. AddRoundKey:  XOR del bloque con la llave de ronda
//     2. SubBytes:     Sustitución no-lineal mediante S-Box (tabla AES)
//     3. ShiftRows:    Permutación de bytes para difusión espacial
//
// Modo CBC:
//   Cifrado: C[i] = E(P[i] XOR C[i-1]),  C[-1] = IV
//   Descifrado: P[i] = D(C[i]) XOR C[i-1], C[-1] = IV
//   Esto encadena los bloques, por lo que patrones idénticos en el plaintext
//   producen ciphertext diferente (a diferencia del modo ECB).
// ============================================================================

#include "crypto.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>

// =================== S-BOX (Tabla de Sustitución AES) ===================
// Esta S-Box es una constante pública derivada matemáticamente del inverso
// multiplicativo en GF(2^8). Provee la no-linealidad esencial del cifrado.
static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

// S-Box Inversa para el descifrado
static const uint8_t INV_SBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

// =================== KEY SCHEDULE (Expansión de Llave) ===================
// Genera NUM_ROUNDS+1 llaves de ronda a partir de la llave maestra de 16 bytes.
// Cada llave de ronda se deriva mediante XOR con constante de ronda + sustitución S-Box.
static void key_schedule(const uint8_t master_key[CRYPTO_KEY_SIZE],
                         uint8_t round_keys[CRYPTO_NUM_ROUNDS + 1][CRYPTO_KEY_SIZE]) {
    // Ronda 0 = llave maestra directa
    memcpy(round_keys[0], master_key, CRYPTO_KEY_SIZE);

    for (int r = 1; r <= CRYPTO_NUM_ROUNDS; r++) {
        for (int i = 0; i < CRYPTO_KEY_SIZE; i++) {
            // Derivar cada byte: S-Box del byte anterior XOR con constante de ronda
            round_keys[r][i] = SBOX[round_keys[r-1][i] ^ (uint8_t)(r * 37 + i * 13)];
        }
    }
}

// =================== CIFRADO DE BLOQUE SPN ===================
// Cifra un único bloque de 16 bytes in-place usando la red SPN.
static void block_encrypt(uint8_t block[CRYPTO_BLOCK_SIZE],
                          const uint8_t round_keys[CRYPTO_NUM_ROUNDS + 1][CRYPTO_KEY_SIZE]) {
    for (int r = 0; r < CRYPTO_NUM_ROUNDS; r++) {
        // Paso 1: AddRoundKey - Mezcla con la llave de ronda
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            block[i] ^= round_keys[r][i];

        // Paso 2: SubBytes - Sustitución no-lineal
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            block[i] = SBOX[block[i]];

        // Paso 3: ShiftRows - Permutación para difusión
        // Rotar los bytes del bloque hacia la izquierda por (r+1) posiciones
        uint8_t temp[CRYPTO_BLOCK_SIZE];
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            temp[i] = block[(i + r + 1) % CRYPTO_BLOCK_SIZE];
        memcpy(block, temp, CRYPTO_BLOCK_SIZE);
    }
    // AddRoundKey final (ronda extra sin S-Box ni ShiftRows)
    for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
        block[i] ^= round_keys[CRYPTO_NUM_ROUNDS][i];
}

// Descifra un único bloque de 16 bytes in-place (operación inversa exacta).
static void block_decrypt(uint8_t block[CRYPTO_BLOCK_SIZE],
                          const uint8_t round_keys[CRYPTO_NUM_ROUNDS + 1][CRYPTO_KEY_SIZE]) {
    // Invertir la AddRoundKey final
    for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
        block[i] ^= round_keys[CRYPTO_NUM_ROUNDS][i];

    // Invertir las rondas en orden reverso
    for (int r = CRYPTO_NUM_ROUNDS - 1; r >= 0; r--) {
        // Paso 3 inverso: ShiftRows inverso (rotar a la derecha)
        uint8_t temp[CRYPTO_BLOCK_SIZE];
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            temp[(i + r + 1) % CRYPTO_BLOCK_SIZE] = block[i];
        memcpy(block, temp, CRYPTO_BLOCK_SIZE);

        // Paso 2 inverso: SubBytes inverso
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            block[i] = INV_SBOX[block[i]];

        // Paso 1 inverso: AddRoundKey (XOR es su propia inversa)
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            block[i] ^= round_keys[r][i];
    }
}

// =================== PKCS7 PADDING ===================
// PKCS7 agrega N bytes de valor N, donde N es la cantidad necesaria para
// completar el último bloque. Si el dato ya está alineado, se agrega un
// bloque completo de padding (16 bytes de valor 0x10).

static size_t pkcs7_pad(const uint8_t *input, size_t input_size, uint8_t **output) {
    uint8_t pad_value = CRYPTO_BLOCK_SIZE - (input_size % CRYPTO_BLOCK_SIZE);
    size_t padded_size = input_size + pad_value;

    *output = malloc(padded_size);
    if (!*output) return 0;

    memcpy(*output, input, input_size);
    // Rellenar los bytes de padding con el valor pad_value
    memset(*output + input_size, pad_value, pad_value);

    return padded_size;
}

static size_t pkcs7_unpad(const uint8_t *data, size_t data_size) {
    if (data_size == 0 || data_size % CRYPTO_BLOCK_SIZE != 0) return 0;

    uint8_t pad_value = data[data_size - 1];
    // Validar que el padding sea correcto (entre 1 y BLOCK_SIZE)
    if (pad_value == 0 || pad_value > CRYPTO_BLOCK_SIZE) return 0;

    // Verificar que todos los bytes de padding tengan el mismo valor
    for (size_t i = data_size - pad_value; i < data_size; i++) {
        if (data[i] != pad_value) return 0;
    }

    return data_size - pad_value;
}

// =================== DERIVACIÓN DE LLAVE ===================
void crypto_derive_key(const char *password, size_t password_len, uint8_t key[CRYPTO_KEY_SIZE]) {
    // Fase 1: Distribuir los bytes del password sobre la llave con XOR
    memset(key, 0, CRYPTO_KEY_SIZE);
    for (size_t i = 0; i < password_len; i++) {
        key[i % CRYPTO_KEY_SIZE] ^= (uint8_t)password[i];
    }

    // Fase 2: Difusión mediante 256 rondas de S-Box
    // Esto propaga la entropía del password por todo el espacio de la llave,
    // eliminando patrones predecibles y distribuyendo los bits uniformemente.
    for (int round = 0; round < 256; round++) {
        for (int i = 0; i < CRYPTO_KEY_SIZE; i++) {
            key[i] = SBOX[key[i] ^ (uint8_t)(round + i * 7)];
        }
    }
}

// =================== GENERACIÓN DE IV ===================
void crypto_generate_iv(uint8_t iv[CRYPTO_BLOCK_SIZE]) {
    // Leer entropía directamente del pool del Kernel de Linux
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t bytes_read = read(fd, iv, CRYPTO_BLOCK_SIZE);
        close(fd);
        if (bytes_read == CRYPTO_BLOCK_SIZE) return; // Éxito
    }

    // Fallback (no debería llegar aquí en Linux)
    fprintf(stderr, "[WARN] No se pudo leer /dev/urandom, usando fallback\n");
    for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++) {
        iv[i] = (uint8_t)(i * 41 + 97);
    }
}

// =================== CIFRADO CBC ===================
size_t crypto_encrypt(const uint8_t *plaintext, size_t plaintext_size,
                      const uint8_t key[CRYPTO_KEY_SIZE],
                      const uint8_t iv[CRYPTO_BLOCK_SIZE],
                      uint8_t **ciphertext) {
    // 1. Aplicar padding PKCS7
    uint8_t *padded = NULL;
    size_t padded_size = pkcs7_pad(plaintext, plaintext_size, &padded);
    if (padded_size == 0 || !padded) return 0;

    // 2. Expandir la llave en llaves de ronda
    uint8_t round_keys[CRYPTO_NUM_ROUNDS + 1][CRYPTO_KEY_SIZE];
    key_schedule(key, round_keys);

    // 3. Alocar buffer de salida (mismo tamaño que el padded)
    *ciphertext = malloc(padded_size);
    if (!*ciphertext) {
        free(padded);
        return 0;
    }

    // 4. Cifrar bloque por bloque en modo CBC
    uint8_t prev_block[CRYPTO_BLOCK_SIZE];
    memcpy(prev_block, iv, CRYPTO_BLOCK_SIZE); // C[-1] = IV

    size_t num_blocks = padded_size / CRYPTO_BLOCK_SIZE;
    for (size_t b = 0; b < num_blocks; b++) {
        uint8_t block[CRYPTO_BLOCK_SIZE];
        memcpy(block, padded + b * CRYPTO_BLOCK_SIZE, CRYPTO_BLOCK_SIZE);

        // XOR con el bloque cifrado anterior (encadenamiento CBC)
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            block[i] ^= prev_block[i];

        // Cifrar el bloque
        block_encrypt(block, round_keys);

        // Guardar resultado y actualizar el bloque previo
        memcpy(*ciphertext + b * CRYPTO_BLOCK_SIZE, block, CRYPTO_BLOCK_SIZE);
        memcpy(prev_block, block, CRYPTO_BLOCK_SIZE);
    }

    // 5. Limpiar material sensible del stack
    explicit_bzero(round_keys, sizeof(round_keys));
    explicit_bzero(prev_block, sizeof(prev_block));
    free(padded);

    return padded_size;
}

// =================== DESCIFRADO CBC ===================
size_t crypto_decrypt(const uint8_t *ciphertext, size_t ciphertext_size,
                      const uint8_t key[CRYPTO_KEY_SIZE],
                      const uint8_t iv[CRYPTO_BLOCK_SIZE],
                      uint8_t **plaintext) {
    if (ciphertext_size == 0 || ciphertext_size % CRYPTO_BLOCK_SIZE != 0) return 0;

    // 1. Expandir la llave
    uint8_t round_keys[CRYPTO_NUM_ROUNDS + 1][CRYPTO_KEY_SIZE];
    key_schedule(key, round_keys);

    // 2. Alocar buffer de salida
    uint8_t *decrypted = malloc(ciphertext_size);
    if (!decrypted) return 0;

    // 3. Descifrar bloque por bloque en modo CBC
    const uint8_t *prev_block = iv; // C[-1] = IV
    size_t num_blocks = ciphertext_size / CRYPTO_BLOCK_SIZE;

    for (size_t b = 0; b < num_blocks; b++) {
        uint8_t block[CRYPTO_BLOCK_SIZE];
        memcpy(block, ciphertext + b * CRYPTO_BLOCK_SIZE, CRYPTO_BLOCK_SIZE);

        // Descifrar el bloque
        block_decrypt(block, round_keys);

        // XOR con el bloque cifrado anterior para obtener el plaintext
        for (int i = 0; i < CRYPTO_BLOCK_SIZE; i++)
            block[i] ^= prev_block[i];

        memcpy(decrypted + b * CRYPTO_BLOCK_SIZE, block, CRYPTO_BLOCK_SIZE);

        // El bloque previo para el siguiente ciclo es el ciphertext actual
        prev_block = ciphertext + b * CRYPTO_BLOCK_SIZE;
    }

    // 4. Remover padding PKCS7
    size_t original_size = pkcs7_unpad(decrypted, ciphertext_size);
    if (original_size == 0) {
        // Padding inválido: posible clave incorrecta
        free(decrypted);
        explicit_bzero(round_keys, sizeof(round_keys));
        return 0;
    }

    *plaintext = decrypted;

    // 5. Limpiar material sensible
    explicit_bzero(round_keys, sizeof(round_keys));

    return original_size;
}

// =================== BORRADO SEGURO DE MEMORIA ===================
void crypto_secure_wipe(void *ptr, size_t size) {
    // explicit_bzero() está garantizado por POSIX/Linux para NO ser eliminado
    // por el optimizador del compilador, a diferencia de memset() que puede
    // ser removido si el compilador detecta que la variable "ya no se usa".
    explicit_bzero(ptr, size);
}

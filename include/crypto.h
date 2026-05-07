#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define CRYPTO_BLOCK_SIZE 16  // Tamaño del bloque en bytes (128 bits)
#define CRYPTO_KEY_SIZE   16  // Tamaño de la llave derivada (128 bits)
#define CRYPTO_NUM_ROUNDS 10  // Rondas del cifrado SPN

// ===================== INTERFAZ PÚBLICA =====================

// Deriva una llave criptográfica de 16 bytes a partir de un password de texto plano.
// Utiliza múltiples rondas de sustitución S-Box para difundir la entropía del password.
void crypto_derive_key(const char *password, size_t password_len, uint8_t key[CRYPTO_KEY_SIZE]);

// Genera un Vector de Inicialización (IV) aleatorio de 16 bytes.
// Lee directamente de /dev/urandom (fuente de entropía del Kernel de Linux).
void crypto_generate_iv(uint8_t iv[CRYPTO_BLOCK_SIZE]);

// Cifra datos usando un cifrado de bloque SPN en modo CBC con padding PKCS7.
// Pipeline: plaintext → PKCS7 pad → CBC-encrypt → ciphertext
// Retorna el tamaño del buffer cifrado, o 0 en caso de error.
// El caller DEBE liberar *ciphertext con free().
size_t crypto_encrypt(const uint8_t *plaintext, size_t plaintext_size,
                      const uint8_t key[CRYPTO_KEY_SIZE],
                      const uint8_t iv[CRYPTO_BLOCK_SIZE],
                      uint8_t **ciphertext);

// Descifra datos usando el cifrado SPN en modo CBC, removiendo el padding PKCS7.
// Pipeline: ciphertext → CBC-decrypt → PKCS7 unpad → plaintext
// Retorna el tamaño del buffer descifrado, o 0 en caso de error.
// El caller DEBE liberar *plaintext con free().
size_t crypto_decrypt(const uint8_t *ciphertext, size_t ciphertext_size,
                      const uint8_t key[CRYPTO_KEY_SIZE],
                      const uint8_t iv[CRYPTO_BLOCK_SIZE],
                      uint8_t **plaintext);

// Destruye de forma segura un bloque de memoria sensible (llaves, passwords).
// Usa explicit_bzero() para garantizar que el compilador NO optimize la limpieza.
void crypto_secure_wipe(void *ptr, size_t size);

#endif // CRYPTO_H

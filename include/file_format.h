#ifndef FILE_FORMAT_H
#define FILE_FORMAT_H

#include <stdint.h>

// "EDTX" en formato Little-Endian (Editor Texto)
#define EDITOR_MAGIC_NUMBER 0x58544445 

// Estructura de cabecera de archivo (Versión 2 - Con soporte de cifrado).
// Utilizamos __attribute__((packed)) para evitar el "padding" (relleno de bytes) 
// que el compilador suele hacer por temas de alineación. Así, el struct medirá 
// exactamente la suma de los bytes de sus tipos.
//
// Layout binario en disco:
//   [MAGIC 4B][VER 1B][COMP 1B][ENC 1B][RSV 1B][ORIG_SIZE 8B][COMP_SIZE 8B][IV 16B]
//   Total: 4 + 1 + 1 + 1 + 1 + 8 + 8 + 16 = 40 bytes
typedef struct __attribute__((packed)) {
    uint32_t magic_number;     // 4 bytes: Identificador de nuestro formato propietario
    uint8_t  version;          // 1 byte:  Versión del formato (2 = con cifrado)
    uint8_t  is_compressed;    // 1 byte:  Bandera (1 si RLE, 0 plano)
    uint8_t  is_encrypted;     // 1 byte:  Bandera (1 si cifrado SPN-CBC, 0 plano)
    uint8_t  reserved;         // 1 byte:  Reservado para uso futuro
    uint64_t original_size;    // 8 bytes: Tamaño original del texto plano
    uint64_t compressed_size;  // 8 bytes: Tamaño después de compresión (antes de cifrado)
    uint8_t  iv[16];           // 16 bytes: Vector de Inicialización para CBC
} EditorFileHeader;

#endif

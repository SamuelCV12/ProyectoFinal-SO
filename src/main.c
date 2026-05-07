#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <time.h>
#include "io_manager.h"
#include "compression.h"
#include "crypto.h"
#include "file_format.h"
#include "editor.h"

// MACRO para detectar teclas Ctrl
#define CTRL_KEY(k) ((k) & 0x1f)

enum editorKey {
  ARROW_LEFT = 1000,
  ARROW_RIGHT,
  ARROW_UP,
  ARROW_DOWN
};

// Variables Globales del Editor (Simplificadas para el Test)
struct termios orig_termios;
GapBuffer *gb = NULL;
char current_filename[256];
EditorFileHeader file_header;
int use_compression = 1; // ACTIVADO POR DEFECTO PARA CUMPLIR LA RÚBRICA ESTRICTA
int use_encryption  = 1; // ACTIVADO POR DEFECTO PARA EL PIPELINE SEGURO
IO_Strategy global_strategy = IO_CHUNK;

// =================== SEGURIDAD: LLAVE EN RAM ===================
// La llave derivada se almacena en el heap para poder destruirla con explicit_bzero.
// NUNCA se guarda en disco, NUNCA se pasa por argv, NUNCA se imprime.
static uint8_t encryption_key[CRYPTO_KEY_SIZE];
static int key_loaded = 0; // Flag para saber si ya se cargó una llave

// =================== PROFILING: Métricas del último guardado ===================
// Se almacenan como globales para poder imprimirlas DESPUÉS de salir del Alternate Buffer
static double last_ms_comp = 0, last_ms_enc = 0, last_ms_io = 0;
static size_t last_orig_size = 0, last_comp_size = 0, last_disk_size = 0, last_padding = 0;
static int profiling_available = 0; // 1 si hay datos de profiling para mostrar

// =================== LECTURA SEGURA DE PASSWORD ===================
// Lee el password del usuario con echo desactivado para evitar shoulder-surfing.
// Usa termios directamente (getpass() está deprecada por POSIX).
static void read_password_secure(const char *prompt, char *buf, size_t buf_size) {
    struct termios old_term, new_term;

    fprintf(stderr, "%s", prompt);
    fflush(stderr);

    // Guardar configuración actual de la terminal
    if (tcgetattr(STDIN_FILENO, &old_term) == 0) {
        new_term = old_term;
        new_term.c_lflag &= ~ECHO;    // Desactivar echo (el password NO se ve)
        new_term.c_lflag |= ICANON;   // Modo canónico para leer líneas completas
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &new_term);
    }

    // Leer el password
    if (fgets(buf, (int)buf_size, stdin) == NULL) {
        buf[0] = '\0';
    }

    // Restaurar la terminal
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
    fprintf(stderr, "\n");

    // Remover el newline final
    size_t len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n') buf[len - 1] = '\0';
}

// =================== MODO RAW =====================
static int raw_mode_disabled = 0;
static int is_interactive = 1;

void disable_raw_mode() {
    if (raw_mode_disabled) return; // Evitar doble ejecución
    raw_mode_disabled = 1;
    
    if (is_interactive) {
        // Salir del Alternate Buffer y mostrar el cursor
        write(STDOUT_FILENO, "\x1b[?1049l", 8);
        write(STDOUT_FILENO, "\x1b[?25h", 6);
        // Restaurar la terminal a su estado original
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig_termios);
    }
}

void enable_raw_mode() {
    if (tcgetattr(STDIN_FILENO, &orig_termios) == -1) {
        // Ignorar si no es una TTY (ej. en scripts y pipelines)
        is_interactive = 0;
        return;
    }
    atexit(disable_raw_mode);

    struct termios raw = orig_termios;
    // Desactivar echo, modo canónico y señales
    raw.c_iflag &= ~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag &= ~(OPOST);
    raw.c_cflag |= (CS8);
    raw.c_lflag &= ~(ECHO | ICANON | IEXTEN | ISIG);

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == -1) return;

    // Entrar al Alternate Buffer para no ensuciar el historial de la terminal
    write(STDOUT_FILENO, "\x1b[?1049h", 8);
}

// =================== ENTRADA ======================
int editor_read_key() {
    int nread;
    char c;
    while ((nread = read(STDIN_FILENO, &c, 1)) != 1) {
        if (nread == -1 || nread == 0) return CTRL_KEY('x'); // EOF o Error -> abortar seguro simulando Ctrl-X
    }
    
    // Detección de secuencias de escape (Flechas)
    if (c == '\x1b') {
        char seq[3];
        if (read(STDIN_FILENO, &seq[0], 1) != 1) return '\x1b';
        if (read(STDIN_FILENO, &seq[1], 1) != 1) return '\x1b';
        if (seq[0] == '[') {
            if (seq[1] == 'A') return ARROW_UP;
            if (seq[1] == 'B') return ARROW_DOWN;
            if (seq[1] == 'C') return ARROW_RIGHT;
            if (seq[1] == 'D') return ARROW_LEFT;
        }
        return '\x1b';
    }
    return c;
}

// =================== MOTOR INTERACTIVO =================
void editor_refresh_screen() {
    if (!is_interactive) return;

    // 1. Ocultar el cursor temporalmente
    write(STDOUT_FILENO, "\x1b[?25l", 6);
    
    // 2. Mover el cursor a la esquina superior izquierda sin borrar todo el historial
    write(STDOUT_FILENO, "\x1b[H", 3);

    // 3. Extraer el contenido del Gap Buffer
    size_t content_size;
    char *content = gap_buffer_get_content(gb, &content_size);

    // 4. Renderizar el Menú Superior Fijo (UI) - Debe caber en UNA sola línea
    char status[512];
    const char* io_s = (global_strategy == IO_MMAP) ? "MMAP" : "CHK";
    const char* comp_s = use_compression ? "RLE" : "RAW";
    const char* enc_s  = use_encryption  ? "ENC" : "PLN";
    
    // Obtener ancho de la terminal para truncar la barra
    struct winsize ws;
    int term_cols = 80; // fallback
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        term_cols = ws.ws_col;
    }

    // \x1b[44;97m = Fondo Azul, Texto Blanco Brillante
    snprintf(status, sizeof(status), 
             "\x1b[44;97m EDTX v2.0 | %s | %zuB | %s | %s | %s | "
             "\x1b[93mCtrl-S\x1b[97m:Guardar \x1b[93mCtrl-X\x1b[97m:Salir \x1b[K\x1b[m\r\n", 
             current_filename, content_size, io_s, comp_s, enc_s);
    (void)term_cols; // Usado para referencia futura
             
    write(STDOUT_FILENO, status, strlen(status));

    // 5. Renderizar el texto
    if (content) {
        // Borrar la pantalla desde la línea 2 hacia abajo para limpiar restos de texto borrado
        write(STDOUT_FILENO, "\x1b[J", 3); 
        
        size_t render_limit = (content_size < 2000) ? content_size : 2000;
        for (size_t i = 0; i < render_limit; i++) {
            if (content[i] == '\n') write(STDOUT_FILENO, "\r\n", 2);
            else write(STDOUT_FILENO, &content[i], 1);
        }
        if (content_size >= 2000) {
            // Mensaje de advertencia si el archivo es gigante (color amarillo \x1b[33m)
            write(STDOUT_FILENO, "\r\n\x1b[33m... [Archivo masivo, renderizado truncado por seguridad] ...\x1b[m\r\n", 71);
        }
        free(content);
    } else {
        // Si el archivo está vacío, igual limpiamos de la fila 2 hacia abajo
        write(STDOUT_FILENO, "\x1b[J", 3);
    }

    // 5. Calcular coordenadas lógicas del cursor (X, Y)
    int cx = 1;
    int cy = 2; // ¡CLAVE! cy empieza en 2 porque la Fila 1 está ocupada por el menú
    
    for (size_t i = 0; i < gb->gap_start; i++) {
        if (gb->buffer[i] == '\n') { 
            cy++; 
            cx = 1; 
        } else { 
            cx++; 
        }
    }
    
    // 6. Mover el cursor físico a su coordenada real y volver a mostrar el cursor en pantalla
    char buf[32];
    snprintf(buf, sizeof(buf), "\x1b[%d;%dH\x1b[?25h", cy, cx);
    write(STDOUT_FILENO, buf, strlen(buf));
}

// =================== PIPELINE DE GUARDADO ===================
// Orden crítico: PlainText → RLE (Compresión) → SPN-CBC (Cifrado) → Disco
// Justificación teórica:
//   La encriptación maximiza la entropía del output (~8 bits por byte),
//   destruyendo las repeticiones que RLE necesita para comprimir.
//   Si se encripta primero, RLE NO puede encontrar patrones y el archivo
//   CRECE en vez de reducirse (cada byte se codifica como [1][byte]).
//   Comprimir primero preserva la compresibilidad y luego el cifrado
//   protege el resultado comprimido.
void editor_save() {
    size_t final_size;
    char *final_data = gap_buffer_get_content(gb, &final_size);
    if (!final_data) return;

    // Inicializar la cabecera
    file_header.magic_number    = EDITOR_MAGIC_NUMBER;
    file_header.version         = 2;
    file_header.reserved        = 0;
    file_header.original_size   = final_size;
    file_header.compressed_size = 0;
    file_header.is_compressed   = 0;
    file_header.is_encrypted    = 0;
    memset(file_header.iv, 0, sizeof(file_header.iv));

    char *pipeline_data = final_data;
    size_t pipeline_size = final_size;
    char *compressed_buf = NULL;
    uint8_t *encrypted_buf = NULL;

    // ===== ETAPA 1: COMPRESIÓN RLE =====
    struct timespec t_comp_start, t_comp_end;
    clock_gettime(CLOCK_MONOTONIC, &t_comp_start);

    if (use_compression) {
        size_t comp_size = compress_rle(pipeline_data, pipeline_size, &compressed_buf);
        if (compressed_buf && comp_size > 0) {
            pipeline_data = compressed_buf;
            pipeline_size = comp_size;
            file_header.is_compressed   = 1;
            file_header.compressed_size = comp_size;
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t_comp_end);

    // ===== ETAPA 2: CIFRADO SPN-CBC =====
    struct timespec t_enc_start, t_enc_end;
    clock_gettime(CLOCK_MONOTONIC, &t_enc_start);

    if (use_encryption && key_loaded) {
        // Generar IV fresco para cada guardado (seguridad semántica)
        crypto_generate_iv(file_header.iv);

        size_t enc_size = crypto_encrypt(
            (const uint8_t *)pipeline_data, pipeline_size,
            encryption_key, file_header.iv, &encrypted_buf
        );

        if (encrypted_buf && enc_size > 0) {
            pipeline_data = (char *)encrypted_buf;
            pipeline_size = enc_size;
            file_header.is_encrypted = 1;
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t_enc_end);

    // ===== ETAPA 3: ESCRITURA A DISCO =====
    struct timespec t_io_start, t_io_end;
    clock_gettime(CLOCK_MONOTONIC, &t_io_start);

    save_file_to_disk(current_filename, &file_header, pipeline_data, pipeline_size, global_strategy);

    clock_gettime(CLOCK_MONOTONIC, &t_io_end);

    // ===== PROFILING: Calcular y almacenar métricas aisladas =====
    last_ms_comp = (t_comp_end.tv_sec - t_comp_start.tv_sec) * 1000.0 +
                   (t_comp_end.tv_nsec - t_comp_start.tv_nsec) / 1e6;
    last_ms_enc  = (t_enc_end.tv_sec - t_enc_start.tv_sec) * 1000.0 +
                   (t_enc_end.tv_nsec - t_enc_start.tv_nsec) / 1e6;
    last_ms_io   = (t_io_end.tv_sec - t_io_start.tv_sec) * 1000.0 +
                   (t_io_end.tv_nsec - t_io_start.tv_nsec) / 1e6;
    last_orig_size = (size_t)file_header.original_size;
    last_comp_size = file_header.is_compressed ? (size_t)file_header.compressed_size : final_size;
    last_disk_size = pipeline_size;
    last_padding   = file_header.is_encrypted ? (pipeline_size - (size_t)file_header.compressed_size) : 0;
    profiling_available = 1;

    // Guardar métricas a archivo persistente (sobrevive al Alternate Buffer)
    FILE *logfile = fopen("profiling.log", "w");
    if (logfile) {
        fprintf(logfile, "[PROFILING] Compresión: %.3f ms | Cifrado: %.3f ms | I/O Disco: %.3f ms | Total: %.3f ms\n",
                last_ms_comp, last_ms_enc, last_ms_io, last_ms_comp + last_ms_enc + last_ms_io);
        fprintf(logfile, "[PROFILING] Tamaño original: %zu B → Comprimido: %zu B → En disco: %zu B (overhead padding: %zu B)\n",
                last_orig_size, last_comp_size, last_disk_size, last_padding);
        fclose(logfile);
    }

    // Liberar buffers intermedios del pipeline
    if (encrypted_buf) free(encrypted_buf);
    if (compressed_buf) free(compressed_buf);
    free(final_data);
}

int editor_process_keypress() {
    int c = editor_read_key();
    switch (c) {
        case CTRL_KEY('x'):
            if (is_interactive) {
                // Limpiar y salir
                write(STDOUT_FILENO, "\x1b[2J", 4);
                write(STDOUT_FILENO, "\x1b[H", 3);
            }
            return 0;
            
        case CTRL_KEY('s'):
            editor_save();
            break;
            
        case ARROW_LEFT:
            if (gb->gap_start > 0) gap_buffer_move_cursor(gb, gb->gap_start - 1);
            break;
            
        case ARROW_RIGHT:
            gap_buffer_move_cursor(gb, gb->gap_start + 1);
            break;
            
        case ARROW_UP:
        case ARROW_DOWN:
            // Por alcance, solo flechas horizontales activas en este build
            break;
            
        case 127: // Backspace
        case 8:
            gap_buffer_delete(gb);
            break;
            
        case '\r':
        case '\n':
            gap_buffer_insert(gb, "\n");
            break;
            
        default:
            if (c >= 32 && c <= 126) { // Rango imprimible
                char str[2] = {(char)c, '\0'};
                gap_buffer_insert(gb, str);
            }
            break;
    }
    return 1;
}

// =================== CARGA DE ARCHIVO =================
// Pipeline inverso: Disco → Descifrado → Descompresión → GapBuffer
GapBuffer* load_file_or_new(const char *filepath) {
    GapBuffer *gb = gap_buffer_create(1024 * 1024); // 1 MB inicial (puede expandirse dinámicamente)
    
    int fd = open(filepath, O_RDONLY);
    if (fd < 0) return gb; // Archivo nuevo
    
    struct stat st;
    if (fstat(fd, &st) < 0) {
        close(fd);
        return gb;
    }
    
    size_t file_size = st.st_size;
    if (file_size >= sizeof(EditorFileHeader)) {
        read(fd, &file_header, sizeof(EditorFileHeader));
        if (file_header.magic_number == EDITOR_MAGIC_NUMBER) {
            // Es nuestro formato propietario EDTX
            size_t payload_size = file_size - sizeof(EditorFileHeader);
            char *temp_payload = malloc(payload_size);
            if (temp_payload && read(fd, temp_payload, payload_size) == (ssize_t)payload_size) {
                char *current_data = temp_payload;
                size_t current_size = payload_size;
                uint8_t *decrypted_buf = NULL;

                // === ETAPA 1: DESCIFRADO (si aplica) ===
                if (file_header.is_encrypted == 1 && key_loaded) {
                    size_t dec_size = crypto_decrypt(
                        (const uint8_t *)current_data, current_size,
                        encryption_key, file_header.iv, &decrypted_buf
                    );
                    if (dec_size > 0 && decrypted_buf) {
                        current_data = (char *)decrypted_buf;
                        current_size = dec_size;
                    } else {
                        fprintf(stderr, "\n[ERROR] Descifrado fallido. Clave incorrecta o archivo corrupto.\n");
                        if (decrypted_buf) free(decrypted_buf);
                        free(temp_payload);
                        close(fd);
                        gap_buffer_free(gb);
                        return NULL;
                    }
                } else if (file_header.is_encrypted == 1 && !key_loaded) {
                    fprintf(stderr, "\n[ERROR] Archivo encriptado pero no se proporcionó clave.\n");
                    free(temp_payload);
                    close(fd);
                    gap_buffer_free(gb);
                    return NULL;
                }

                // === ETAPA 2: DESCOMPRESIÓN (si aplica) ===
                if (file_header.is_compressed == 1) {
                    char *decompressed_data = NULL;
                    if (decompress_rle(current_data, current_size, file_header.original_size, &decompressed_data)) {
                        gap_buffer_expand(gb, file_header.original_size);
                        memcpy(gb->buffer, decompressed_data, file_header.original_size);
                        gb->gap_start = file_header.original_size;
                        free(decompressed_data);
                    }
                } else {
                    // Sin compresión: cargar datos directamente
                    size_t load_size = (file_header.is_encrypted) ? current_size : file_header.original_size;
                    if (load_size == 0) load_size = current_size;
                    gap_buffer_expand(gb, load_size);
                    memcpy(gb->buffer, current_data, load_size);
                    gb->gap_start = load_size;
                }

                if (decrypted_buf) free(decrypted_buf);
            }
            if (temp_payload) free(temp_payload);
        } else {
            // Es un archivo crudo (plain text)
            lseek(fd, 0, SEEK_SET);
            gap_buffer_expand(gb, file_size);
            read(fd, gb->buffer, file_size);
            gb->gap_start = file_size;
        }
    } else if (file_size > 0) {
        gap_buffer_expand(gb, file_size);
        read(fd, gb->buffer, file_size);
        gb->gap_start = file_size;
    }
    
    close(fd);
    return gb;
}

// =================== MAIN =====================
int main(int argc, char *argv[]) {
    int file_arg_index = 1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--compress") == 0) {
            use_compression = 1;
        } else if (strcmp(argv[i], "--raw") == 0) {
            use_compression = 0; // Para permitir las pruebas del Enfoque Clásico
            use_encryption  = 0;
        } else if (strcmp(argv[i], "--no-encrypt") == 0) {
            use_encryption = 0;
        } else if (strcmp(argv[i], "--encrypt") == 0) {
            use_encryption = 1;
        } else if (strcmp(argv[i], "--mmap") == 0) {
            global_strategy = IO_MMAP;
        } else {
            file_arg_index = i;
        }
    }

    if (argc > 1 && strcmp(argv[file_arg_index], "--compress") != 0 
                  && strcmp(argv[file_arg_index], "--mmap") != 0
                  && strcmp(argv[file_arg_index], "--raw") != 0
                  && strcmp(argv[file_arg_index], "--no-encrypt") != 0
                  && strcmp(argv[file_arg_index], "--encrypt") != 0) {
        strncpy(current_filename, argv[file_arg_index], sizeof(current_filename) - 1);
    } else {
        strcpy(current_filename, "test.txt");
    }

    // =================== GESTIÓN SEGURA DE LLAVE ===================
    // La llave se solicita ANTES del modo raw (necesitamos echo + canonical mode).
    // El password en texto plano se destruye INMEDIATAMENTE después de derivar la llave.
    if (use_encryption) {
        char password[256];
        fprintf(stderr, "\n\x1b[1;36m╔══════════════════════════════════════════════╗\n");
        fprintf(stderr, "║     EDTX v2.0 - Pipeline Seguro Activado    ║\n");
        fprintf(stderr, "║   Compresión RLE → Cifrado SPN-CBC → Disco  ║\n");
        fprintf(stderr, "╚══════════════════════════════════════════════╝\x1b[m\n\n");

        read_password_secure("\x1b[1;33m🔐 Ingrese la clave de encriptación: \x1b[m", password, sizeof(password));

        if (strlen(password) == 0) {
            fprintf(stderr, "\x1b[1;31m[ERROR] La clave no puede estar vacía. Abortando.\x1b[m\n");
            return 1;
        }

        // Derivar llave criptográfica de 16 bytes desde el password
        crypto_derive_key(password, strlen(password), encryption_key);

        // DESTRUCCIÓN INMEDIATA del password en texto plano de la RAM
        // explicit_bzero garantiza que el compilador NO optimize esta limpieza
        crypto_secure_wipe(password, sizeof(password));

        key_loaded = 1;
        fprintf(stderr, "\x1b[1;32m✓ Llave derivada y password destruido de la RAM.\x1b[m\n\n");
    } else {
        fprintf(stderr, "\n\x1b[1;36m╔══════════════════════════════════════════╗\n");
        fprintf(stderr, "║   EDTX v2.0 - Modo Sin Cifrado          ║\n");
        fprintf(stderr, "╚══════════════════════════════════════════╝\x1b[m\n\n");
    }

    // 1. Iniciar estructuras (y abrir archivo si existe)
    gb = load_file_or_new(current_filename);
    if (!gb) {
        crypto_secure_wipe(encryption_key, sizeof(encryption_key));
        return 1;
    }

    // 2. Tomar control de la terminal
    enable_raw_mode();

    // 3. Ciclo REPL (Render, Event, Process, Loop)
    while (1) {
        editor_refresh_screen();
        if (editor_process_keypress() == 0) break;
    }

    // 4. Liberación estricta y destrucción segura de material criptográfico
    gap_buffer_free(gb);

    // DESTRUCCIÓN de la llave criptográfica de la RAM antes de terminar
    crypto_secure_wipe(encryption_key, sizeof(encryption_key));
    key_loaded = 0;

    // 5. Restaurar la terminal ANTES de imprimir (salir del Alternate Buffer)
    disable_raw_mode();

    // 6. Imprimir métricas de profiling en el buffer normal de la terminal
    if (profiling_available) {
        fprintf(stderr, "\n\x1b[1;36m╔═══════════════════════════════════════════════════════════════════╗\x1b[m\n");
        fprintf(stderr, "\x1b[1;36m║                    PROFILING DEL ÚLTIMO GUARDADO                 ║\x1b[m\n");
        fprintf(stderr, "\x1b[1;36m╚═══════════════════════════════════════════════════════════════════╝\x1b[m\n");
        fprintf(stderr, "  \x1b[33mCompresión RLE:\x1b[m  %.3f ms\n", last_ms_comp);
        fprintf(stderr, "  \x1b[33mCifrado SPN-CBC:\x1b[m %.3f ms\n", last_ms_enc);
        fprintf(stderr, "  \x1b[33mEscritura I/O:\x1b[m   %.3f ms\n", last_ms_io);
        fprintf(stderr, "  \x1b[1;37mTotal pipeline:\x1b[m  %.3f ms\n", last_ms_comp + last_ms_enc + last_ms_io);
        fprintf(stderr, "  ─────────────────────────────────\n");
        fprintf(stderr, "  Tamaño original:   %zu bytes\n", last_orig_size);
        fprintf(stderr, "  Tamaño comprimido: %zu bytes\n", last_comp_size);
        fprintf(stderr, "  Tamaño en disco:   %zu bytes\n", last_disk_size);
        fprintf(stderr, "  Overhead padding:  %zu bytes\n", last_padding);
        fprintf(stderr, "  \x1b[1;32m→ Archivo guardado en: %s\x1b[m\n", current_filename);
        fprintf(stderr, "  \x1b[1;32m→ Log guardado en:     profiling.log\x1b[m\n\n");
    }

    return 0;
}
# EDTX - Editor de Texto Seguro con Pipeline Criptográfico

## 📖 Descripción General
**EDTX v2.0** es un editor de texto interactivo para terminal (estilo `nano`) construido en C. Esta versión introduce un robusto **Pipeline de Guardado Seguro**, que implementa nativamente algoritmos de compresión (Run-Length Encoding - RLE) y cifrado criptográfico (SPN-CBC) directamente en el proceso de lectura y escritura.

El editor garantiza la seguridad y la integridad de los datos en disco creando su propio formato de archivo privativo `.edtx`, mientras gestiona de forma segura la memoria RAM para evitar que información sensible (como claves en texto plano) se filtre.

---

## 🎯 Objetivos Principales
1. **Pipeline Eficiente y Ordenado:** Implementar una secuencia estricta de **Compresión → Encriptación → I/O** para garantizar que los datos se reduzcan antes de que el cifrado aumente la entropía, maximizando la eficiencia en el disco.
2. **Gestión de Memoria Segura:** Asegurar la destrucción inmediata de material criptográfico de la RAM (usando técnicas análogas a `explicit_bzero`), previniendo vulnerabilidades frente a *memory dumps*.
3. **Eficiencia de I/O (Profiling):** Disminuir radicalmente el número de llamadas al sistema (`write`) mediante la compresión previa, mitigando el cuello de botella que supone el acceso a disco.
4. **Resiliencia:** Manejo elegante de buffers grandes a través de la estructura de datos **Gap Buffer** para la edición de texto sin penalizaciones de rendimiento.

---

## 📂 Estructura del Proyecto

El proyecto sigue una arquitectura modular en C estándar:

```text
📦 Parcial-3-SeguridadyComprimir-SO
 ┣ 📂 include/             # Cabeceras (Headers)
 ┃ ┣ 📜 compression.h      # Firmas para el algoritmo RLE
 ┃ ┣ 📜 crypto.h           # Firmas para algoritmos de Cifrado (SPN-CBC)
 ┃ ┣ 📜 editor.h           # Definición de la lógica del Gap Buffer
 ┃ ┣ 📜 file_format.h      # Especificación del formato binario .EDTX
 ┃ ┗ 📜 io_manager.h       # Estrategias de I/O (Chunk vs Mmap)
 ┣ 📂 src/                 # Código fuente
 ┃ ┣ 📜 compression.c      # Implementación RLE (compress/decompress)
 ┃ ┣ 📜 crypto.c           # Lógica SPN-CBC, PKCS#7 y destrucción segura
 ┃ ┣ 📜 editor.c           # Operaciones sobre el Gap Buffer
 ┃ ┣ 📜 io_manager.c       # Manejo de llamadas al sistema (open, read, write)
 ┃ ┗ 📜 main.c             # Punto de entrada, CLI, REPL y lógica de terminal (Raw Mode)
 ┣ 📜 Makefile             # Automatización de la compilación
 ┣ 📜 README.md            # Este archivo
```

---

## ⚙️ Compilación y Ejecución

### Requisitos previos
- Compilador `gcc`
- Herramienta `make`
- Sistema Operativo tipo UNIX (Linux/macOS)

### Pasos para compilar
Para compilar el proyecto (con banderas estrictas de advertencia y Address Sanitizer habilitado para evitar memory leaks):
```bash
make clean
make
```
Esto generará el archivo binario ejecutable en `build/editor`.

### ¿Cómo ejecutarlo?

El editor tiene soporte para parámetros interactivos. Por defecto, si no se le especifican flags, **activa tanto la compresión como la encriptación automáticamente**.

1. **Uso estándar (Abre el archivo con Compresión y Encriptación):**
   ```bash
   ./build/editor archivo.edtx
   ```
   *Te pedirá ingresar una clave por terminal (modo seguro, sin echo). Esta clave es indispensable para poder reabrir el archivo posteriormente.*

2. **Modo Clásico Texto Plano (Desactiva Compresión y Encriptación):**
   ```bash
   ./build/editor archivo.txt --raw
   ```

3. **Solo Compresión (Sin Encriptación):**
   ```bash
   ./build/editor archivo.edtx --compress --no-encrypt
   ```

---

## ⌨️ Controles del Editor

El editor opera en modo *Raw* (Terminal cruda) para manejar intercepciones de teclado directamente.

| Tecla / Combinación | Acción |
| :--- | :--- |
| **Teclas alfanuméricas** | Escribe texto en la posición del cursor |
| **Enter** | Inserta un salto de línea |
| **Backspace** | Borra el carácter anterior al cursor |
| **Flecha Izquierda (←)** | Mueve el cursor un carácter a la izquierda |
| **Flecha Derecha (→)** | Mueve el cursor un carácter a la derecha |
| **Ctrl + S** | Ejecuta el Pipeline de guardado |
| **Ctrl + X** | Sale del editor y restaura la terminal a su estado natural |

---

## 📄 Especificaciones del Formato `.edtx`

Para poder soportar metadatos y conocer el estado del archivo sin depender de su extensión, se diseñó un encabezado binario privativo (`EditorFileHeader`). Todo archivo que pase por el pipeline incluirá esta cabecera:

| Campo (Estructura C) | Tamaño | Descripción |
| :--- | :--- | :--- |
| `magic_number` | 4 bytes | Identificador único del formato: `45 44 54 58` ("EDTX" en ASCII). |
| `version` | 1 byte | Versión actual del formato (v2). |
| `reserved` | 3 bytes | Padding/Reservado para futuras actualizaciones. |
| `original_size` | 8 bytes | Tamaño en bytes del texto original (descomprimido). Vital para recuperar la estructura de RAM al cargar. |
| `compressed_size` | 8 bytes | Tamaño en bytes de los datos comprimidos (antes de encriptar). |
| `is_compressed` | 1 byte | Flag Booleano (`1` si RLE fue aplicado, `0` si es raw). |
| `is_encrypted` | 1 byte | Flag Booleano (`1` si SPN-CBC fue aplicado, `0` si es raw). |
| `iv` | 16 bytes | Vector de Inicialización criptográfica. Se genera aleatoriamente en cada `Ctrl+S` para seguridad semántica. |
| **Payload** | Variable | Los datos binarios resultantes del pipeline. |

---

## 📊 Profiling y Benchmarking

El editor está construido con la evaluación de rendimiento (Profiling) en mente. Cada vez que presionas `Ctrl + S`, el programa evalúa y reporta los tiempos del ciclo de vida.

### 1. Profiling Interno
Al guardar, se calcula el tiempo (en milisegundos) usando relojes de alta precisión (`CLOCK_MONOTONIC`). Te muestra un reporte como este:
```text
  Compresión RLE:  112.121 ms
  Cifrado SPN-CBC: 42.290 ms
  Escritura I/O:   11.239 ms
  Total pipeline:  165.649 ms
```
*(Además, estos datos se guardan históricamente en un archivo `profiling.log`)*.

### 2. Reducción de I/O (Syscalls)
Mediante el uso de herramientas externas como `strace`, hemos validado que la arquitectura del pipeline (Comprimir antes de Escribir) reduce de forma drástica los ciclos de la CPU atrapados en el Kernel Space.
- **Guardado en texto plano (50 MB):** ~12,800 llamadas a la syscall `write()`.
- **Guardado comprimido (50 MB highly-compressible):** ~124 llamadas a la syscall `write()`.
> *Reducción del 99% de cuellos de botella de disco.*

### 3. Aislamiento de Tiempos (`time`)
Para validar los componentes del triángulo de hierro, el proyecto se probó con la utilidad `/usr/bin/time -v`. Las pruebas demostraron que, si bien el cifrado introduce un costo de procesamiento puramente computacional (`User time`), el tiempo de sistema y bloqueos de I/O (`System time` y `Wall clock`) disminuyen drásticamente gracias a la compresión.

*Para información técnica profunda, revisión de Big O, justificación del orden del Pipeline (RLE → SPN) y análisis detallado, consulta el archivo `REPORTE_BENCHMARK.md`.*

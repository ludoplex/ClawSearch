# E9Scanner Implementation Specification

## Overview

This document specifies the implementation of a **runtime memory scanner** for e9studio, inspired by [ClawSearch](https://github.com/mrexodia/ClawSearch) (a Cheat Engine-style memory scanner for x64dbg).

E9Studio currently provides static binary rewriting capabilities. This feature adds **dynamic runtime memory scanning** to complement the existing toolset, enabling users to:
1. Instrument a binary with E9Patch
2. Run and attach to the instrumented process
3. Scan memory to find interesting values/addresses
4. Use discovered addresses for further instrumentation or analysis

---

## Feature Requirements

### Core Capabilities

| Feature | Description |
|---------|-------------|
| Process Attachment | Attach to running Linux processes via `ptrace` |
| Memory Region Enumeration | Parse `/proc/[pid]/maps` to find readable memory regions |
| Multi-type Value Search | Support for int8, int16, int32, int64, float, double |
| Initial Scan | First scan with exact/greater/less than comparisons |
| Subsequent Scans | Filter results with changed/unchanged/increased/decreased |
| Fast Scan Mode | Configurable alignment for faster scanning |
| Results Persistence | Save/load results between scans |

### Scan Types

**Initial Scan Types:**
- `EQUAL` - Find values equal to input
- `GREATER_THAN` - Find values greater than input
- `LESS_THAN` - Find values less than input

**Subsequent Scan Types:**
- `EQUAL` - Value equals input
- `CHANGED` - Value changed from previous scan
- `UNCHANGED` - Value same as previous scan
- `GREATER_THAN` - Value greater than input
- `LESS_THAN` - Value less than input
- `INCREASED` - Value increased from previous scan
- `DECREASED` - Value decreased from previous scan

### Value Types

```c
typedef enum {
    VALUE_INT8,    // 1 byte
    VALUE_INT16,   // 2 bytes
    VALUE_INT32,   // 4 bytes (default)
    VALUE_INT64,   // 8 bytes
    VALUE_FLOAT,   // 4 bytes
    VALUE_DOUBLE   // 8 bytes
} ValueType;
```

---

## Architecture

### Directory Structure

```
e9studio/
├── src/
│   ├── e9patch/           # Existing
│   ├── e9tool/            # Existing
│   └── e9scanner/         # NEW
│       ├── e9scanner.c        # CLI entry point
│       ├── e9scanner.h        # Public API
│       ├── process.c          # Process attachment (ptrace)
│       ├── process.h
│       ├── regions.c          # Memory region enumeration
│       ├── regions.h
│       ├── search.c           # Search algorithms
│       ├── search.h
│       ├── results.c          # Results management
│       ├── results.h
│       ├── types.c            # Type conversion utilities
│       └── types.h
├── doc/
│   └── e9scanner.md       # Documentation
└── Makefile               # Update to build e9scanner
```

### Component Diagram

```
┌─────────────────────────────────────────────────────────┐
│                     e9scanner CLI                        │
├─────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐  │
│  │   process   │  │   search    │  │     results     │  │
│  │  (ptrace)   │  │ (algorithms)│  │  (persistence)  │  │
│  └──────┬──────┘  └──────┬──────┘  └────────┬────────┘  │
│         │                │                   │          │
│  ┌──────┴──────┐  ┌──────┴──────┐  ┌────────┴────────┐  │
│  │   regions   │  │    types    │  │   file I/O      │  │
│  │ (/proc/maps)│  │ (conversion)│  │                 │  │
│  └─────────────┘  └─────────────┘  └─────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

---

## Data Structures

### Process Handle

```c
// process.h
typedef struct {
    pid_t pid;
    int attached;
    int mem_fd;              // /proc/[pid]/mem file descriptor
} Process;

int process_attach(pid_t pid, Process *proc);
int process_detach(Process *proc);
ssize_t process_read(Process *proc, uintptr_t addr, void *buf, size_t len);
ssize_t process_write(Process *proc, uintptr_t addr, const void *buf, size_t len);
```

### Memory Regions

```c
// regions.h
typedef struct {
    uintptr_t start;
    uintptr_t end;
    int readable;
    int writable;
    int executable;
    char pathname[256];
} MemoryRegion;

typedef struct {
    MemoryRegion *regions;
    size_t count;
    size_t capacity;
} RegionList;

int regions_enumerate(pid_t pid, RegionList *list);
void regions_free(RegionList *list);
```

### Search Results

```c
// results.h
typedef struct {
    uintptr_t address;
    uint64_t previous_value;  // For changed/unchanged comparisons
} SearchResult;

typedef struct {
    SearchResult *results;
    size_t count;
    size_t capacity;
    ValueType value_type;
    size_t value_size;
} ResultList;

int results_save(ResultList *list, const char *filename);
int results_load(ResultList *list, const char *filename);
void results_free(ResultList *list);
```

### Scan Options

```c
// search.h
typedef enum {
    SCAN_EQUAL,
    SCAN_CHANGED,
    SCAN_UNCHANGED,
    SCAN_GREATER,
    SCAN_LESS,
    SCAN_INCREASED,
    SCAN_DECREASED
} ScanType;

typedef struct {
    ValueType value_type;
    ScanType scan_type;
    union {
        int64_t as_int;
        double as_float;
    } target_value;
    int fast_scan;           // Enable alignment optimization
    size_t alignment;        // Scan step (1, 2, 4, 8)
    int hex_input;           // Parse input as hex
} ScanOptions;

// First scan - searches all memory
int scan_first(Process *proc, RegionList *regions, ScanOptions *opts, ResultList *results);

// Subsequent scan - filters existing results
int scan_next(Process *proc, ScanOptions *opts, ResultList *results);
```

---

## Implementation Details

### 1. Process Attachment (`process.c`)

Use `ptrace` for attachment and `/proc/[pid]/mem` for efficient memory reading:

```c
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <fcntl.h>

int process_attach(pid_t pid, Process *proc) {
    // Attach via ptrace
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == -1) {
        perror("ptrace attach");
        return -1;
    }

    // Wait for process to stop
    int status;
    waitpid(pid, &status, 0);
    if (!WIFSTOPPED(status)) {
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }

    // Open /proc/[pid]/mem for efficient reading
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    proc->mem_fd = open(path, O_RDONLY);
    if (proc->mem_fd == -1) {
        perror("open /proc/pid/mem");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }

    proc->pid = pid;
    proc->attached = 1;
    return 0;
}

ssize_t process_read(Process *proc, uintptr_t addr, void *buf, size_t len) {
    // Use pread for efficient reading at offset
    return pread(proc->mem_fd, buf, len, (off_t)addr);
}

int process_detach(Process *proc) {
    if (proc->mem_fd >= 0) {
        close(proc->mem_fd);
        proc->mem_fd = -1;
    }
    if (proc->attached) {
        ptrace(PTRACE_DETACH, proc->pid, NULL, NULL);
        proc->attached = 0;
    }
    return 0;
}
```

### 2. Memory Region Enumeration (`regions.c`)

Parse `/proc/[pid]/maps`:

```c
int regions_enumerate(pid_t pid, RegionList *list) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);

    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        uintptr_t start, end;
        char perms[5];
        unsigned long offset;
        int dev_major, dev_minor;
        unsigned long inode;
        char pathname[256] = {0};

        int n = sscanf(line, "%lx-%lx %4s %lx %x:%x %lu %255s",
                       &start, &end, perms, &offset,
                       &dev_major, &dev_minor, &inode, pathname);

        if (n >= 7 && perms[0] == 'r') {  // Only readable regions
            MemoryRegion region = {
                .start = start,
                .end = end,
                .readable = (perms[0] == 'r'),
                .writable = (perms[1] == 'w'),
                .executable = (perms[2] == 'x')
            };
            strncpy(region.pathname, pathname, sizeof(region.pathname) - 1);

            // Add to list (grow if needed)
            if (list->count >= list->capacity) {
                list->capacity = list->capacity ? list->capacity * 2 : 64;
                list->regions = realloc(list->regions,
                                        list->capacity * sizeof(MemoryRegion));
            }
            list->regions[list->count++] = region;
        }
    }

    fclose(f);
    return 0;
}
```

### 3. Search Implementation (`search.c`)

Reference implementation based on ClawSearch's `csScanner.cpp`:

```c
// Value comparison (inspired by ClawSearch MatchDataEqual/MatchDataDifference)
static int compare_values(const void *mem, const void *target,
                          ValueType type, ScanType scan_type) {
    switch (type) {
    case VALUE_INT32: {
        int32_t m = *(int32_t*)mem;
        int32_t t = *(int32_t*)target;
        switch (scan_type) {
        case SCAN_EQUAL:   return m == t;
        case SCAN_GREATER: return m > t;
        case SCAN_LESS:    return m < t;
        default: return 0;
        }
    }
    case VALUE_FLOAT: {
        float m = *(float*)mem;
        float t = *(float*)target;
        float epsilon = FLT_EPSILON;
        switch (scan_type) {
        case SCAN_EQUAL:   return fabsf(m - t) < epsilon;
        case SCAN_GREATER: return m > t;
        case SCAN_LESS:    return m < t;
        default: return 0;
        }
    }
    // ... handle other types similarly
    }
    return 0;
}

int scan_first(Process *proc, RegionList *regions,
               ScanOptions *opts, ResultList *results) {

    size_t value_size = get_value_size(opts->value_type);
    size_t step = opts->fast_scan ? opts->alignment : 1;
    size_t buf_size = 0x10000;  // 64KB buffer
    uint8_t *buffer = malloc(buf_size);

    results->value_type = opts->value_type;
    results->value_size = value_size;

    for (size_t i = 0; i < regions->count; i++) {
        MemoryRegion *region = &regions->regions[i];
        uintptr_t addr = region->start;

        while (addr < region->end) {
            size_t chunk = region->end - addr;
            if (chunk > buf_size) chunk = buf_size;

            ssize_t nread = process_read(proc, addr, buffer, chunk);
            if (nread <= 0) {
                addr += buf_size;
                continue;
            }

            // Scan the buffer
            for (size_t off = 0; off + value_size <= (size_t)nread; off += step) {
                if (compare_values(buffer + off, &opts->target_value,
                                   opts->value_type, opts->scan_type)) {
                    // Found a match - add to results
                    add_result(results, addr + off, buffer + off, value_size);
                }
            }

            addr += nread;
        }
    }

    free(buffer);
    return 0;
}

int scan_next(Process *proc, ScanOptions *opts, ResultList *results) {
    size_t value_size = results->value_size;
    uint8_t current_value[8];

    size_t write_idx = 0;
    for (size_t i = 0; i < results->count; i++) {
        SearchResult *res = &results->results[i];

        if (process_read(proc, res->address, current_value, value_size) != (ssize_t)value_size) {
            continue;  // Memory no longer readable, skip
        }

        int match = 0;
        switch (opts->scan_type) {
        case SCAN_EQUAL:
        case SCAN_GREATER:
        case SCAN_LESS:
            match = compare_values(current_value, &opts->target_value,
                                   opts->value_type, opts->scan_type);
            break;
        case SCAN_CHANGED:
            match = memcmp(current_value, &res->previous_value, value_size) != 0;
            break;
        case SCAN_UNCHANGED:
            match = memcmp(current_value, &res->previous_value, value_size) == 0;
            break;
        case SCAN_INCREASED:
            match = compare_values(current_value, &res->previous_value,
                                   opts->value_type, SCAN_GREATER);
            break;
        case SCAN_DECREASED:
            match = compare_values(current_value, &res->previous_value,
                                   opts->value_type, SCAN_LESS);
            break;
        }

        if (match) {
            // Update previous value and keep result
            memcpy(&res->previous_value, current_value, value_size);
            if (write_idx != i) {
                results->results[write_idx] = *res;
            }
            write_idx++;
        }
    }

    results->count = write_idx;
    return 0;
}
```

### 4. Results Persistence (`results.c`)

Simple binary format for saving/loading:

```c
#define RESULTS_MAGIC 0x45395343  // "E9SC"
#define RESULTS_VERSION 1

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t value_type;
    uint32_t value_size;
    uint64_t count;
} ResultsHeader;

int results_save(ResultList *list, const char *filename) {
    FILE *f = fopen(filename, "wb");
    if (!f) return -1;

    ResultsHeader header = {
        .magic = RESULTS_MAGIC,
        .version = RESULTS_VERSION,
        .value_type = list->value_type,
        .value_size = list->value_size,
        .count = list->count
    };

    fwrite(&header, sizeof(header), 1, f);
    fwrite(list->results, sizeof(SearchResult), list->count, f);
    fclose(f);
    return 0;
}

int results_load(ResultList *list, const char *filename) {
    FILE *f = fopen(filename, "rb");
    if (!f) return -1;

    ResultsHeader header;
    if (fread(&header, sizeof(header), 1, f) != 1 ||
        header.magic != RESULTS_MAGIC ||
        header.version != RESULTS_VERSION) {
        fclose(f);
        return -1;
    }

    list->value_type = header.value_type;
    list->value_size = header.value_size;
    list->count = header.count;
    list->capacity = header.count;
    list->results = malloc(list->count * sizeof(SearchResult));

    fread(list->results, sizeof(SearchResult), list->count, f);
    fclose(f);
    return 0;
}
```

---

## CLI Interface

### Usage

```bash
# First scan - find all int32 values equal to 100
e9scanner --pid 12345 --type int32 --value 100

# First scan with hex value
e9scanner --pid 12345 --type int32 --value 0x64 --hex

# First scan with fast mode (4-byte alignment)
e9scanner --pid 12345 --type int32 --value 100 --fast --align 4

# Save results to file
e9scanner --pid 12345 --type int32 --value 100 --output scan1.dat

# Subsequent scan - find changed values
e9scanner --pid 12345 --scan changed --input scan1.dat --output scan2.dat

# Subsequent scan - find values that increased
e9scanner --pid 12345 --scan increased --input scan2.dat

# List results
e9scanner --list --input scan2.dat
```

### CLI Implementation (`e9scanner.c`)

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static struct option long_options[] = {
    {"pid",     required_argument, 0, 'p'},
    {"type",    required_argument, 0, 't'},
    {"value",   required_argument, 0, 'v'},
    {"scan",    required_argument, 0, 's'},
    {"input",   required_argument, 0, 'i'},
    {"output",  required_argument, 0, 'o'},
    {"fast",    no_argument,       0, 'f'},
    {"align",   required_argument, 0, 'a'},
    {"hex",     no_argument,       0, 'x'},
    {"list",    no_argument,       0, 'l'},
    {"help",    no_argument,       0, 'h'},
    {0, 0, 0, 0}
};

int main(int argc, char *argv[]) {
    pid_t pid = 0;
    ValueType value_type = VALUE_INT32;
    ScanType scan_type = SCAN_EQUAL;
    char *input_file = NULL;
    char *output_file = NULL;
    int fast_scan = 0;
    size_t alignment = 4;
    int hex_input = 0;
    int list_only = 0;
    union { int64_t i; double f; } value = {0};

    // Parse options...
    int opt;
    while ((opt = getopt_long(argc, argv, "p:t:v:s:i:o:fa:xlh",
                               long_options, NULL)) != -1) {
        switch (opt) {
        case 'p': pid = atoi(optarg); break;
        case 't': value_type = parse_value_type(optarg); break;
        case 'v': parse_value(optarg, value_type, hex_input, &value); break;
        case 's': scan_type = parse_scan_type(optarg); break;
        case 'i': input_file = optarg; break;
        case 'o': output_file = optarg; break;
        case 'f': fast_scan = 1; break;
        case 'a': alignment = atoi(optarg); break;
        case 'x': hex_input = 1; break;
        case 'l': list_only = 1; break;
        case 'h': print_usage(); return 0;
        }
    }

    // Execute scan...
    if (list_only && input_file) {
        ResultList results = {0};
        results_load(&results, input_file);
        printf("Found %zu results:\n", results.count);
        for (size_t i = 0; i < results.count && i < 100; i++) {
            printf("  0x%lx\n", results.results[i].address);
        }
        results_free(&results);
        return 0;
    }

    // ... rest of implementation
}
```

---

## Integration with E9Studio

### Makefile Updates

Add to the main Makefile:

```makefile
E9SCANNER_SRC = src/e9scanner/e9scanner.c \
                src/e9scanner/process.c \
                src/e9scanner/regions.c \
                src/e9scanner/search.c \
                src/e9scanner/results.c \
                src/e9scanner/types.c

e9scanner: $(E9SCANNER_SRC)
	$(CC) $(CFLAGS) -o $@ $^ -lm

all: e9patch e9tool e9scanner

install: all
	cp e9scanner $(PREFIX)/bin/
```

### IDE Plugin Integration

Add scanner commands to VSCode extension (`ide-plugins/vscode/package.json`):

```json
{
  "contributes": {
    "commands": [
      {
        "command": "e9studio.scannerAttach",
        "title": "E9: Attach Scanner to Process"
      },
      {
        "command": "e9studio.scannerFirstScan",
        "title": "E9: First Memory Scan"
      },
      {
        "command": "e9studio.scannerNextScan",
        "title": "E9: Next Memory Scan"
      },
      {
        "command": "e9studio.scannerShowResults",
        "title": "E9: Show Scan Results"
      }
    ]
  }
}
```

---

## Testing

### Unit Tests

Create `test/test_scanner.c`:

```c
// Test value comparison
void test_compare_int32_equal() {
    int32_t mem = 100;
    int32_t target = 100;
    assert(compare_values(&mem, &target, VALUE_INT32, SCAN_EQUAL) == 1);
}

void test_compare_float_equal() {
    float mem = 3.14159f;
    float target = 3.14159f;
    assert(compare_values(&mem, &target, VALUE_FLOAT, SCAN_EQUAL) == 1);
}

// Test region parsing
void test_regions_parse() {
    // Create mock /proc/pid/maps content and test parsing
}

// Test results save/load
void test_results_persistence() {
    ResultList list = {0};
    add_result(&list, 0x1000, ...);
    add_result(&list, 0x2000, ...);

    results_save(&list, "/tmp/test.dat");

    ResultList loaded = {0};
    results_load(&loaded, "/tmp/test.dat");

    assert(loaded.count == list.count);
    assert(loaded.results[0].address == 0x1000);
}
```

### Integration Test

```bash
#!/bin/bash
# test_scanner_integration.sh

# Start a test process
./test_target &
PID=$!
sleep 1

# First scan for initial value (100)
./e9scanner --pid $PID --type int32 --value 100 --output /tmp/scan1.dat
echo "First scan complete"

# Modify value in test process (externally or via signal)
kill -USR1 $PID  # Signal to increment value

# Next scan for increased values
./e9scanner --pid $PID --scan increased --input /tmp/scan1.dat --output /tmp/scan2.dat
echo "Second scan complete"

# List results
./e9scanner --list --input /tmp/scan2.dat

kill $PID
```

---

## Acceptance Criteria

1. **Process Attachment**: Can attach to and detach from running Linux processes
2. **Memory Reading**: Can read memory from all readable regions of attached process
3. **First Scan**: Can perform initial scan with equal/greater/less comparisons
4. **Subsequent Scan**: Can filter results with all 7 scan types
5. **Value Types**: Supports int8, int16, int32, int64, float, double
6. **Fast Scan**: Alignment optimization reduces scan time significantly
7. **Persistence**: Can save and load results between sessions
8. **CLI**: Functional command-line interface with all options
9. **Documentation**: Usage documented in `doc/e9scanner.md`
10. **Tests**: Unit and integration tests pass

---

## References

- **ClawSearch Source**: https://github.com/mrexodia/ClawSearch
  - `csScanner.cpp` - Core scanning algorithms
  - `csScanner.h` - Data structures and enums
  - `SearchResult.h` - Result storage structure

- **Linux APIs**:
  - `ptrace(2)` - Process trace
  - `/proc/[pid]/maps` - Memory mappings
  - `/proc/[pid]/mem` - Process memory

- **E9Patch Documentation**: https://github.com/GJDuck/e9patch

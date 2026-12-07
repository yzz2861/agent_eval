/*
 * Minimal yajl 2.x ABI-compatible strict JSON parser used only as a test
 * double by scripts/verify_interval_selection.py.
 *
 * The evaluation environment may not have libyajl installed and has no
 * network access, so ijson's real yajl2 ctypes backend cannot be loaded
 * against the genuine yajl library. This small, self-contained parser
 * implements just the yajl C API surface that ijson's ctypes backend uses
 * (yajl_alloc/config/parse/complete_parse/get_error/free_error/free/version
 * and the yajl_callbacks struct layout) and drives the exact same callback
 * ABI. It is a strict single-pass validator: every byte of the document is
 * parsed, including elements that ijson's interval selector later drops.
 *
 * When a real libyajl is available (or YAJL_DLL points at one), the
 * verification script prefers it and never builds/loads this shim.
 *
 * Build (macOS): cc -O2 -dynamiclib -o libyajl_abi_shim.dylib yajl_abi_shim.c
 * Build (Linux): cc -O2 -shared -fPIC -o libyajl_abi_shim.so yajl_abi_shim.c
 */

#include <ctype.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct yajl_handle_t *yajl_handle;

typedef struct {
    int (*yajl_null)(void *ctx);
    int (*yajl_boolean)(void *ctx, int boolVal);
    int (*yajl_integer)(void *ctx, long long integerVal);
    int (*yajl_double)(void *ctx, double doubleVal);
    int (*yajl_number)(void *ctx, const char *numberVal, size_t numberLen);
    int (*yajl_string)(void *ctx, const unsigned char *stringVal, size_t stringLen);
    int (*yajl_start_map)(void *ctx);
    int (*yajl_map_key)(void *ctx, const unsigned char *key, size_t stringLen);
    int (*yajl_end_map)(void *ctx);
    int (*yajl_start_array)(void *ctx);
    int (*yajl_end_array)(void *ctx);
} yajl_callbacks;

struct yajl_handle_t {
    const yajl_callbacks *cb;
    void *ctx;
    unsigned char *data;
    size_t len;
    size_t cap;
    char *err;
    int allow_comments;
    int multiple_values;
};

int yajl_version(void) {
    return 20100; /* major=2, minor=1, micro=0 */
}

yajl_handle yajl_alloc(const yajl_callbacks *callbacks, void *alloc_funcs, void *ctx) {
    (void)alloc_funcs;
    yajl_handle handle = (yajl_handle)calloc(1, sizeof(*handle));
    if (handle == NULL) {
        return NULL;
    }
    handle->cb = callbacks;
    handle->ctx = ctx;
    return handle;
}

int yajl_config(yajl_handle handle, int option, ...) {
    if (handle == NULL) {
        return 0;
    }
    va_list args;
    va_start(args, option);
    int value = va_arg(args, int);
    va_end(args);
    if (option == 1) {            /* YAJL_ALLOW_COMMENTS */
        handle->allow_comments = value;
    } else if (option == 8) {    /* YAJL_ALLOW_MULTIPLE_VALUES */
        handle->multiple_values = value;
    }
    return 1;
}

static void set_error(yajl_handle handle, const char *fmt, ...) {
    char buffer[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    free(handle->err);
    handle->err = strdup(buffer);
}

int yajl_parse(yajl_handle handle, const unsigned char *text, size_t length) {
    if (handle == NULL) {
        return 3; /* yajl_status_error */
    }
    if (handle->len + length + 1 > handle->cap) {
        size_t cap = handle->cap ? handle->cap : (size_t)1 << 16;
        while (cap < handle->len + length + 1) {
            cap <<= 1;
        }
        unsigned char *grown = (unsigned char *)realloc(handle->data, cap);
        if (grown == NULL) {
            set_error(handle, "out of memory while buffering input");
            return 3;
        }
        handle->data = grown;
        handle->cap = cap;
    }
    if (length > 0) {
        memcpy(handle->data + handle->len, text, length);
    }
    handle->len += length;
    handle->data[handle->len] = 0;
    return 0; /* yajl_status_ok; parsing happens at complete_parse */
}

unsigned char *yajl_get_error(yajl_handle handle, int verbose,
                              const unsigned char *json_text, size_t json_length) {
    (void)verbose;
    (void)json_text;
    (void)json_length;
    const char *message = (handle != NULL && handle->err != NULL)
                              ? handle->err
                              : "yajl_abi_shim: unknown error";
    size_t length = strlen(message) + 1;
    unsigned char *result = (unsigned char *)malloc(length);
    if (result != NULL) {
        memcpy(result, message, length);
    }
    return result;
}

void yajl_free_error(yajl_handle handle, unsigned char *error) {
    (void)handle;
    free(error);
}

void yajl_free(yajl_handle handle) {
    if (handle == NULL) {
        return;
    }
    free(handle->data);
    free(handle->err);
    free(handle);
}

/* ------------------------------------------------------------------ */
/* Strict recursive-descent JSON parser driving the yajl callbacks.     */
/* ------------------------------------------------------------------ */

typedef struct {
    yajl_handle handle;
    const unsigned char *input;
    size_t length;
    size_t position;
    int canceled;
} Parser;

static void parse_error(Parser *parser, const char *fmt, ...) {
    char detail[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(detail, sizeof(detail), fmt, args);
    va_end(args);
    set_error(parser->handle, "parse error at byte offset %zu: %s",
              parser->position, detail);
}

static int hex_value(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void skip_whitespace(Parser *parser) {
    while (parser->position < parser->length) {
        unsigned char c = parser->input[parser->position];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            parser->position++;
        } else if (parser->handle->allow_comments && c == '/' &&
                   parser->position + 1 < parser->length) {
            if (parser->input[parser->position + 1] == '/') {
                while (parser->position < parser->length &&
                       parser->input[parser->position] != '\n') {
                    parser->position++;
                }
            } else if (parser->input[parser->position + 1] == '*') {
                parser->position += 2;
                while (parser->position + 1 < parser->length &&
                       !(parser->input[parser->position] == '*' &&
                         parser->input[parser->position + 1] == '/')) {
                    parser->position++;
                }
                parser->position += 2;
            } else {
                break;
            }
        } else {
            break;
        }
    }
}

static int emit_void(Parser *parser, int (*callback)(void *)) {
    if (callback == NULL) {
        return 1;
    }
    if (callback(parser->handle->ctx) == 0) {
        parser->canceled = 1;
        return 0;
    }
    return 1;
}

static int emit_string(Parser *parser,
                       int (*callback)(void *, const unsigned char *, size_t),
                       const unsigned char *value, size_t length) {
    if (callback == NULL) {
        return 1;
    }
    if (callback(parser->handle->ctx, value, length) == 0) {
        parser->canceled = 1;
        return 0;
    }
    return 1;
}

/* Parses a JSON string whose opening quote is the current byte. Returns the
 * decoded UTF-8 bytes in out (malloc'd) and its length in out_length. */
static int parse_json_string(Parser *parser, unsigned char **out, size_t *out_length) {
    size_t capacity = 64;
    size_t length = 0;
    unsigned char *buffer = (unsigned char *)malloc(capacity);
    if (buffer == NULL) {
        parse_error(parser, "out of memory");
        return 0;
    }
    parser->position++; /* consume opening quote */
    while (parser->position < parser->length) {
        unsigned char c = parser->input[parser->position++];
        if (c == '"') {
            *out = buffer;
            *out_length = length;
            return 1;
        }
        if (c < 0x20) {
            parse_error(parser, "unescaped control character in string");
            free(buffer);
            return 0;
        }
        if (c == '\\') {
            if (parser->position >= parser->length) {
                parse_error(parser, "unterminated escape sequence");
                free(buffer);
                return 0;
            }
            unsigned char escape = parser->input[parser->position++];
            switch (escape) {
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case '/': c = '/'; break;
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'u': {
                    unsigned int codepoint = 0;
                    for (int k = 0; k < 4; k++) {
                        if (parser->position >= parser->length) {
                            parse_error(parser, "truncated unicode escape");
                            free(buffer);
                            return 0;
                        }
                        int digit = hex_value(parser->input[parser->position++]);
                        if (digit < 0) {
                            parse_error(parser, "invalid hexadecimal digit in unicode escape");
                            free(buffer);
                            return 0;
                        }
                        codepoint = (codepoint << 4) | (unsigned int)digit;
                    }
                    if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
                        if (parser->position + 6 <= parser->length &&
                            parser->input[parser->position] == '\\' &&
                            parser->input[parser->position + 1] == 'u') {
                            parser->position += 2;
                            unsigned int low = 0;
                            for (int k = 0; k < 4; k++) {
                                int digit = hex_value(parser->input[parser->position++]);
                                if (digit < 0) {
                                    parse_error(parser, "invalid low surrogate");
                                    free(buffer);
                                    return 0;
                                }
                                low = (low << 4) | (unsigned int)digit;
                            }
                            if (low < 0xDC00 || low > 0xDFFF) {
                                parse_error(parser, "invalid surrogate pair");
                                free(buffer);
                                return 0;
                            }
                            codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00);
                        } else {
                            parse_error(parser, "high surrogate without low surrogate");
                            free(buffer);
                            return 0;
                        }
                    }
                    unsigned char encoded[4];
                    int encoded_length;
                    if (codepoint < 0x80) {
                        encoded[0] = (unsigned char)codepoint;
                        encoded_length = 1;
                    } else if (codepoint < 0x800) {
                        encoded[0] = (unsigned char)(0xC0 | (codepoint >> 6));
                        encoded[1] = (unsigned char)(0x80 | (codepoint & 0x3F));
                        encoded_length = 2;
                    } else if (codepoint < 0x10000) {
                        encoded[0] = (unsigned char)(0xE0 | (codepoint >> 12));
                        encoded[1] = (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F));
                        encoded[2] = (unsigned char)(0x80 | (codepoint & 0x3F));
                        encoded_length = 3;
                    } else {
                        encoded[0] = (unsigned char)(0xF0 | (codepoint >> 18));
                        encoded[1] = (unsigned char)(0x80 | ((codepoint >> 12) & 0x3F));
                        encoded[2] = (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F));
                        encoded[3] = (unsigned char)(0x80 | (codepoint & 0x3F));
                        encoded_length = 4;
                    }
                    if (length + (size_t)encoded_length > capacity) {
                        while (capacity < length + (size_t)encoded_length) capacity *= 2;
                        buffer = (unsigned char *)realloc(buffer, capacity);
                    }
                    memcpy(buffer + length, encoded, (size_t)encoded_length);
                    length += (size_t)encoded_length;
                    continue;
                }
                default:
                    parse_error(parser, "invalid string escape");
                    free(buffer);
                    return 0;
            }
        }
        if (length + 1 > capacity) {
            capacity *= 2;
            buffer = (unsigned char *)realloc(buffer, capacity);
        }
        buffer[length++] = c;
    }
    parse_error(parser, "unterminated string");
    free(buffer);
    return 0;
}

static int parse_number(Parser *parser) {
    size_t start = parser->position;
    if (parser->position < parser->length && parser->input[parser->position] == '-') {
        parser->position++;
    }
    if (parser->position >= parser->length) {
        parse_error(parser, "unexpected end in number");
        return 0;
    }
    if (parser->input[parser->position] == '0') {
        parser->position++;
    } else if (parser->input[parser->position] >= '1' &&
               parser->input[parser->position] <= '9') {
        while (parser->position < parser->length &&
               isdigit(parser->input[parser->position])) {
            parser->position++;
        }
    } else {
        parse_error(parser, "invalid number");
        return 0;
    }
    if (parser->position < parser->length && parser->input[parser->position] == '.') {
        parser->position++;
        size_t fraction_start = parser->position;
        while (parser->position < parser->length &&
               isdigit(parser->input[parser->position])) {
            parser->position++;
        }
        if (parser->position == fraction_start) {
            parse_error(parser, "number fraction requires digits");
            return 0;
        }
    }
    if (parser->position < parser->length &&
        (parser->input[parser->position] == 'e' ||
         parser->input[parser->position] == 'E')) {
        parser->position++;
        if (parser->position < parser->length &&
            (parser->input[parser->position] == '+' ||
             parser->input[parser->position] == '-')) {
            parser->position++;
        }
        size_t exponent_start = parser->position;
        while (parser->position < parser->length &&
               isdigit(parser->input[parser->position])) {
            parser->position++;
        }
        if (parser->position == exponent_start) {
            parse_error(parser, "number exponent requires digits");
            return 0;
        }
    }
    size_t number_length = parser->position - start;
    return emit_string(parser,
                        (int (*)(void *, const unsigned char *, size_t))
                        parser->handle->cb->yajl_number,
                        parser->input + start, number_length);
}

static int parse_literal(Parser *parser, const char *literal, int kind) {
    size_t literal_length = strlen(literal);
    if (parser->position + literal_length > parser->length ||
        memcmp(parser->input + parser->position, literal, literal_length) != 0) {
        parse_error(parser, "invalid literal");
        return 0;
    }
    parser->position += literal_length;
    if (kind == 0) {
        return emit_void(parser, parser->handle->cb->yajl_null);
    }
    if (parser->handle->cb->yajl_boolean == NULL) {
        return 1;
    }
    int boolean_value = (kind == 1) ? 1 : 0;
    if (parser->handle->cb->yajl_boolean(parser->handle->ctx, boolean_value) == 0) {
        parser->canceled = 1;
        return 0;
    }
    return 1;
}

static int parse_value(Parser *parser);

static int parse_array(Parser *parser) {
    parser->position++; /* consume '[' */
    if (!emit_void(parser, parser->handle->cb->yajl_start_array)) {
        return 0;
    }
    skip_whitespace(parser);
    if (parser->position < parser->length && parser->input[parser->position] == ']') {
        parser->position++;
        return emit_void(parser, parser->handle->cb->yajl_end_array);
    }
    for (;;) {
        if (!parse_value(parser)) {
            return 0;
        }
        skip_whitespace(parser);
        if (parser->position >= parser->length) {
            parse_error(parser, "unterminated array");
            return 0;
        }
        if (parser->input[parser->position] == ',') {
            parser->position++;
            skip_whitespace(parser);
            continue;
        }
        if (parser->input[parser->position] == ']') {
            parser->position++;
            return emit_void(parser, parser->handle->cb->yajl_end_array);
        }
        parse_error(parser, "expected ',' or ']' in array");
        return 0;
    }
}

static int parse_object(Parser *parser) {
    parser->position++; /* consume '{' */
    if (!emit_void(parser, parser->handle->cb->yajl_start_map)) {
        return 0;
    }
    skip_whitespace(parser);
    if (parser->position < parser->length && parser->input[parser->position] == '}') {
        parser->position++;
        return emit_void(parser, parser->handle->cb->yajl_end_map);
    }
    for (;;) {
        skip_whitespace(parser);
        if (parser->position >= parser->length ||
            parser->input[parser->position] != '"') {
            parse_error(parser, "expected object key string");
            return 0;
        }
        unsigned char *key;
        size_t key_length;
        if (!parse_json_string(parser, &key, &key_length)) {
            return 0;
        }
        int emitted = emit_string(parser, parser->handle->cb->yajl_map_key,
                                  key, key_length);
        free(key);
        if (!emitted) {
            return 0;
        }
        skip_whitespace(parser);
        if (parser->position >= parser->length ||
            parser->input[parser->position] != ':') {
            parse_error(parser, "expected ':' after object key");
            return 0;
        }
        parser->position++;
        skip_whitespace(parser);
        if (!parse_value(parser)) {
            return 0;
        }
        skip_whitespace(parser);
        if (parser->position >= parser->length) {
            parse_error(parser, "unterminated object");
            return 0;
        }
        if (parser->input[parser->position] == ',') {
            parser->position++;
            continue;
        }
        if (parser->input[parser->position] == '}') {
            parser->position++;
            return emit_void(parser, parser->handle->cb->yajl_end_map);
        }
        parse_error(parser, "expected ',' or '}' in object");
        return 0;
    }
}

static int parse_value(Parser *parser) {
    skip_whitespace(parser);
    if (parser->position >= parser->length) {
        parse_error(parser, "unexpected end of input");
        return 0;
    }
    unsigned char c = parser->input[parser->position];
    if (c == '{') {
        return parse_object(parser);
    }
    if (c == '[') {
        return parse_array(parser);
    }
    if (c == '"') {
        unsigned char *value;
        size_t value_length;
        if (!parse_json_string(parser, &value, &value_length)) {
            return 0;
        }
        int emitted = emit_string(parser, parser->handle->cb->yajl_string,
                                  value, value_length);
        free(value);
        return emitted;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return parse_number(parser);
    }
    if (parser->position + 4 <= parser->length &&
        memcmp(parser->input + parser->position, "true", 4) == 0) {
        return parse_literal(parser, "true", 1);
    }
    if (parser->position + 5 <= parser->length &&
        memcmp(parser->input + parser->position, "false", 5) == 0) {
        return parse_literal(parser, "false", 2);
    }
    if (parser->position + 4 <= parser->length &&
        memcmp(parser->input + parser->position, "null", 4) == 0) {
        return parse_literal(parser, "null", 0);
    }
    parse_error(parser, "unexpected character '%c' (0x%02x)", c, c);
    return 0;
}

int yajl_complete_parse(yajl_handle handle) {
    if (handle == NULL) {
        return 3;
    }
    if (handle->len == 0) {
        set_error(handle, "unexpected end of input (empty document)");
        return 2; /* YAJL_INSUFFICIENT_DATA */
    }
    Parser parser;
    parser.handle = handle;
    parser.input = handle->data;
    parser.length = handle->len;
    parser.position = 0;
    parser.canceled = 0;

    skip_whitespace(&parser);
    if (!parse_value(&parser)) {
        return parser.canceled ? 1 : 3;
    }
    if (parser.canceled) {
        return 1;
    }
    skip_whitespace(&parser);
    if (handle->multiple_values) {
        while (parser.position < parser.length) {
            skip_whitespace(&parser);
            if (parser.position >= parser.length) {
                break;
            }
            if (!parse_value(&parser)) {
                return parser.canceled ? 1 : 3;
            }
            if (parser.canceled) {
                return 1;
            }
            skip_whitespace(&parser);
        }
    } else if (parser.position < parser.length) {
        parse_error(&parser, "trailing data after JSON value");
        return 3;
    }
    return 0; /* YAJL_OK */
}

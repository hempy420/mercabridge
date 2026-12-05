// Minimal JSON reader for Stratum messages. Numbers keep their exact source text, so 64-bit
// integers (HooHash job words) never pass through a double. SPDX-License-Identifier: MIT
#ifndef JSON_MINI_H
#define JSON_MINI_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef enum { JN_NULL, JN_BOOL, JN_NUM, JN_STR, JN_ARR, JN_OBJ } jn_type;

typedef struct jnode {
    jn_type t;
    int b;           // JN_BOOL
    char *s;         // JN_NUM (raw text) / JN_STR (unescaped)
    char *key;       // member name when inside an object
    struct jnode *kids;
    int n, cap;
} jnode;

static inline void jn_free_node(jnode *x) {
    if (!x) return;
    for (int i = 0; i < x->n; i++) jn_free_node(&x->kids[i]);
    free(x->kids);
    free(x->s);
    free(x->key);
    x->kids = NULL;
    x->s = x->key = NULL;
    x->n = x->cap = 0;
}

static inline void jn_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') (*p)++;
}

static inline char *jn_str(const char **p) { // at opening quote
    (*p)++;
    size_t cap = 32, n = 0;
    char *o = (char *)malloc(cap);
    while (**p && **p != '"') {
        char c = **p;
        if (c == '\\') {
            (*p)++;
            c = **p;
            switch (c) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'u': // keep ASCII only; replace others with '?'
                {
                    unsigned v = 0;
                    for (int i = 0; i < 4 && (*p)[1]; i++) {
                        (*p)++;
                        char h = **p;
                        v = v * 16 + (unsigned)(h <= '9' ? h - '0' : (h | 32) - 'a' + 10);
                    }
                    c = v < 128 ? (char)v : '?';
                }
                break;
            default: break; // \" \\ \/
            }
        }
        if (n + 2 > cap) o = (char *)realloc(o, cap *= 2);
        o[n++] = c;
        (*p)++;
    }
    if (**p == '"') (*p)++;
    o[n] = 0;
    return o;
}

static inline int jn_parse_val(const char **p, jnode *x, int depth);

static inline jnode *jn_push(jnode *x) {
    if (x->n == x->cap) {
        x->cap = x->cap ? x->cap * 2 : 4;
        x->kids = (jnode *)realloc(x->kids, sizeof(jnode) * x->cap);
    }
    jnode *k = &x->kids[x->n++];
    memset(k, 0, sizeof *k);
    return k;
}

static inline int jn_parse_val(const char **p, jnode *x, int depth) {
    if (depth > 32) return -1;
    jn_ws(p);
    char c = **p;
    if (c == '{' || c == '[') {
        x->t = c == '{' ? JN_OBJ : JN_ARR;
        char end = c == '{' ? '}' : ']';
        (*p)++;
        jn_ws(p);
        if (**p == end) {
            (*p)++;
            return 0;
        }
        for (;;) {
            jnode *k = jn_push(x);
            if (x->t == JN_OBJ) {
                jn_ws(p);
                if (**p != '"') return -1;
                k->key = jn_str(p);
                jn_ws(p);
                if (**p != ':') return -1;
                (*p)++;
            }
            if (jn_parse_val(p, k, depth + 1)) return -1;
            jn_ws(p);
            if (**p == ',') {
                (*p)++;
                continue;
            }
            if (**p == end) {
                (*p)++;
                return 0;
            }
            return -1;
        }
    }
    if (c == '"') {
        x->t = JN_STR;
        x->s = jn_str(p);
        return 0;
    }
    if (!strncmp(*p, "true", 4)) { x->t = JN_BOOL; x->b = 1; *p += 4; return 0; }
    if (!strncmp(*p, "false", 5)) { x->t = JN_BOOL; x->b = 0; *p += 5; return 0; }
    if (!strncmp(*p, "null", 4)) { x->t = JN_NULL; *p += 4; return 0; }
    if (c == '-' || (c >= '0' && c <= '9')) {
        const char *s = *p;
        while (**p && strchr("+-0123456789.eE", **p)) (*p)++;
        x->t = JN_NUM;
        size_t n = (size_t)(*p - s);
        x->s = (char *)malloc(n + 1);
        memcpy(x->s, s, n);
        x->s[n] = 0;
        return 0;
    }
    return -1;
}

// Parse text into root (caller frees with jn_free_root). Returns 0 on success.
static inline int jn_parse(const char *text, jnode *root) {
    memset(root, 0, sizeof *root);
    const char *p = text;
    return jn_parse_val(&p, root, 0);
}
static inline void jn_free_root(jnode *r) { jn_free_node(r); }

static inline jnode *jn_get(jnode *o, const char *key) {
    if (!o || o->t != JN_OBJ) return NULL;
    for (int i = 0; i < o->n; i++)
        if (o->kids[i].key && !strcmp(o->kids[i].key, key)) return &o->kids[i];
    return NULL;
}
static inline jnode *jn_at(jnode *a, int i) { return (a && a->t == JN_ARR && i < a->n) ? &a->kids[i] : NULL; }

// Exact unsigned 64-bit value of an integer number node (or a decimal string). Returns 0 on success.
static inline int jn_u64(jnode *x, uint64_t *out) {
    if (!x || (x->t != JN_NUM && x->t != JN_STR) || !x->s) return -1;
    const char *s = x->s;
    uint64_t v = 0;
    if (!*s) return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        uint64_t d = (uint64_t)(*s - '0');
        if (v > (UINT64_MAX - d) / 10) return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 0;
}
static inline double jn_num(const jnode *x) { return (x && x->s) ? strtod(x->s, NULL) : 0.0; }

#endif

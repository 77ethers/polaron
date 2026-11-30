/*
 * Native CPython 3 C-API Extension for libpolaron (_polaron).
 *
 * Exposes all four constant-time Polaron parameter sets with:
 *   - Zero external runtime dependencies
 *   - Full Python buffer-protocol support (bytes, bytearray, memoryview)
 *   - GIL release (Py_BEGIN_ALLOW_THREADS) during KeyGen, Sign, and Verify
 *   - Explicit zeroization of temporary secret stack buffers
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include "polaron.h"

#include <stdint.h>
#include <string.h>

static int check_len(const char *name, Py_ssize_t actual, size_t expected) {
    if ((size_t)actual != expected) {
        PyErr_Format(
            PyExc_ValueError,
            "%s must be exactly %zu bytes (got %zd)",
            name,
            expected,
            actual
        );
        return -1;
    }
    return 0;
}

#define DEFINE_PY_SCHEME(PREFIX, SK_LEN, PK_LEN, SIG_LEN, C_KEYGEN, C_SIGN, C_VERIFY) \
static PyObject *py_##PREFIX##_keygen_seed(PyObject *self, PyObject *args) {          \
    (void)self;                                                                       \
    Py_buffer seed_buf;                                                               \
    if (!PyArg_ParseTuple(args, "y*", &seed_buf)) {                                   \
        return NULL;                                                                  \
    }                                                                                 \
    if (check_len("seed", seed_buf.len, (SK_LEN)) != 0) {                             \
        PyBuffer_Release(&seed_buf);                                                  \
        return NULL;                                                                  \
    }                                                                                 \
    uint8_t seed_copy[SK_LEN];                                                        \
    uint8_t pk[PK_LEN];                                                               \
    uint8_t sk[SK_LEN];                                                               \
    memcpy(seed_copy, seed_buf.buf, (SK_LEN));                                        \
    PyBuffer_Release(&seed_buf);                                                      \
    int rc;                                                                           \
    Py_BEGIN_ALLOW_THREADS                                                            \
    rc = C_KEYGEN(pk, sk, seed_copy);                                                 \
    Py_END_ALLOW_THREADS                                                              \
    polaron_zeroize(seed_copy, sizeof(seed_copy));                                    \
    if (rc != 0) {                                                                    \
        polaron_zeroize(sk, sizeof(sk));                                              \
        PyErr_SetString(PyExc_RuntimeError, #C_KEYGEN " failed");                     \
        return NULL;                                                                  \
    }                                                                                 \
    PyObject *py_pk = PyBytes_FromStringAndSize((const char *)pk, (Py_ssize_t)(PK_LEN)); \
    PyObject *py_sk = PyBytes_FromStringAndSize((const char *)sk, (Py_ssize_t)(SK_LEN)); \
    polaron_zeroize(sk, sizeof(sk));                                                  \
    if (!py_pk || !py_sk) {                                                           \
        Py_XDECREF(py_pk);                                                            \
        Py_XDECREF(py_sk);                                                            \
        return NULL;                                                                  \
    }                                                                                 \
    PyObject *tup = PyTuple_New(2);                                                   \
    if (!tup) {                                                                       \
        Py_DECREF(py_pk);                                                             \
        Py_DECREF(py_sk);                                                             \
        return NULL;                                                                  \
    }                                                                                 \
    PyTuple_SET_ITEM(tup, 0, py_pk);                                                  \
    PyTuple_SET_ITEM(tup, 1, py_sk);                                                  \
    return tup;                                                                       \
}                                                                                     \
                                                                                      \
static PyObject *py_##PREFIX##_sign_hedged(PyObject *self, PyObject *args) {          \
    (void)self;                                                                       \
    Py_buffer sk_buf, msg_buf, rand_buf;                                              \
    if (!PyArg_ParseTuple(args, "y*y*y*", &sk_buf, &msg_buf, &rand_buf)) {            \
        return NULL;                                                                  \
    }                                                                                 \
    if (check_len("sk_seed", sk_buf.len, (SK_LEN)) != 0 ||                            \
        check_len("opt_rand", rand_buf.len, 32U) != 0) {                              \
        PyBuffer_Release(&sk_buf);                                                    \
        PyBuffer_Release(&msg_buf);                                                   \
        PyBuffer_Release(&rand_buf);                                                  \
        return NULL;                                                                  \
    }                                                                                 \
    uint8_t sk_copy[SK_LEN];                                                          \
    uint8_t rand_copy[32];                                                            \
    uint8_t sig[SIG_LEN];                                                             \
    memcpy(sk_copy, sk_buf.buf, (SK_LEN));                                            \
    memcpy(rand_copy, rand_buf.buf, 32U);                                             \
    PyBuffer_Release(&sk_buf);                                                        \
    PyBuffer_Release(&rand_buf);                                                      \
    const uint8_t *msg_ptr = (msg_buf.len > 0) ? (const uint8_t *)msg_buf.buf : NULL; \
    size_t msg_len = (size_t)msg_buf.len;                                             \
    int rc;                                                                           \
    Py_BEGIN_ALLOW_THREADS                                                            \
    rc = C_SIGN(sig, msg_ptr, msg_len, sk_copy, rand_copy);                           \
    Py_END_ALLOW_THREADS                                                              \
    PyBuffer_Release(&msg_buf);                                                       \
    polaron_zeroize(sk_copy, sizeof(sk_copy));                                        \
    polaron_zeroize(rand_copy, sizeof(rand_copy));                                    \
    if (rc != 0) {                                                                    \
        PyErr_SetString(PyExc_RuntimeError, #C_SIGN " failed");                       \
        return NULL;                                                                  \
    }                                                                                 \
    return PyBytes_FromStringAndSize((const char *)sig, (Py_ssize_t)(SIG_LEN));       \
}                                                                                     \
                                                                                      \
static PyObject *py_##PREFIX##_verify(PyObject *self, PyObject *args) {               \
    (void)self;                                                                       \
    Py_buffer pk_buf, msg_buf, sig_buf;                                               \
    if (!PyArg_ParseTuple(args, "y*y*y*", &pk_buf, &msg_buf, &sig_buf)) {             \
        return NULL;                                                                  \
    }                                                                                 \
    if ((size_t)pk_buf.len != (PK_LEN) || (size_t)sig_buf.len != (SIG_LEN)) {         \
        PyBuffer_Release(&pk_buf);                                                    \
        PyBuffer_Release(&msg_buf);                                                   \
        PyBuffer_Release(&sig_buf);                                                   \
        Py_RETURN_FALSE;                                                              \
    }                                                                                 \
    const uint8_t *msg_ptr = (msg_buf.len > 0) ? (const uint8_t *)msg_buf.buf : NULL; \
    size_t msg_len = (size_t)msg_buf.len;                                             \
    int rc;                                                                           \
    Py_BEGIN_ALLOW_THREADS                                                            \
    rc = C_VERIFY((const uint8_t *)sig_buf.buf, msg_ptr, msg_len,                     \
                  (const uint8_t *)pk_buf.buf);                                       \
    Py_END_ALLOW_THREADS                                                              \
    PyBuffer_Release(&pk_buf);                                                        \
    PyBuffer_Release(&msg_buf);                                                       \
    PyBuffer_Release(&sig_buf);                                                       \
    if (rc == 0) {                                                                    \
        Py_RETURN_TRUE;                                                               \
    }                                                                                 \
    Py_RETURN_FALSE;                                                                  \
}

DEFINE_PY_SCHEME(
    polaron128f,
    POLARON128F_SK_BYTES,
    POLARON128F_PK_BYTES,
    POLARON128F_SIG_BYTES,
    polaron128f_keygen_seed,
    polaron128f_sign_hedged,
    polaron128f_verify
)

DEFINE_PY_SCHEME(
    polaron128s,
    POLARON128S_SK_BYTES,
    POLARON128S_PK_BYTES,
    POLARON128S_SIG_BYTES,
    polaron128s_keygen_seed,
    polaron128s_sign_hedged,
    polaron128s_verify
)

DEFINE_PY_SCHEME(
    hybrid128f,
    POLARON_HYBRID_128F_SK_BYTES,
    POLARON_HYBRID_128F_PK_BYTES,
    POLARON_HYBRID_128F_SIG_BYTES,
    polaron_hybrid_128f_keygen_seed,
    polaron_hybrid_128f_sign_hedged,
    polaron_hybrid_128f_verify
)

DEFINE_PY_SCHEME(
    hybrid128s,
    POLARON_HYBRID_128S_SK_BYTES,
    POLARON_HYBRID_128S_PK_BYTES,
    POLARON_HYBRID_128S_SIG_BYTES,
    polaron_hybrid_128s_keygen_seed,
    polaron_hybrid_128s_sign_hedged,
    polaron_hybrid_128s_verify
)

static PyMethodDef PolaronMethods[] = {
    {"polaron128f_keygen_seed", py_polaron128f_keygen_seed, METH_VARARGS,
     "Generate (pk, sk) for Polaron-128f from a 32-byte seed."},
    {"polaron128f_sign_hedged", py_polaron128f_sign_hedged, METH_VARARGS,
     "Sign message with Polaron-128f using (sk_seed, msg, opt_rand)."},
    {"polaron128f_verify", py_polaron128f_verify, METH_VARARGS,
     "Verify Polaron-128f signature using (pk, msg, sig)."},

    {"polaron128s_keygen_seed", py_polaron128s_keygen_seed, METH_VARARGS,
     "Generate (pk, sk) for Polaron-128s from a 32-byte seed."},
    {"polaron128s_sign_hedged", py_polaron128s_sign_hedged, METH_VARARGS,
     "Sign message with Polaron-128s using (sk_seed, msg, opt_rand)."},
    {"polaron128s_verify", py_polaron128s_verify, METH_VARARGS,
     "Verify Polaron-128s signature using (pk, msg, sig)."},

    {"hybrid128f_keygen_seed", py_hybrid128f_keygen_seed, METH_VARARGS,
     "Generate (pk, sk) for Ed25519+Polaron-128f hybrid from a 32-byte seed."},
    {"hybrid128f_sign_hedged", py_hybrid128f_sign_hedged, METH_VARARGS,
     "Sign message with Ed25519+Polaron-128f hybrid using (sk_seed, msg, opt_rand)."},
    {"hybrid128f_verify", py_hybrid128f_verify, METH_VARARGS,
     "Verify Ed25519+Polaron-128f hybrid signature using (pk, msg, sig)."},

    {"hybrid128s_keygen_seed", py_hybrid128s_keygen_seed, METH_VARARGS,
     "Generate (pk, sk) for Ed25519+Polaron-128s hybrid from a 32-byte seed."},
    {"hybrid128s_sign_hedged", py_hybrid128s_sign_hedged, METH_VARARGS,
     "Sign message with Ed25519+Polaron-128s hybrid using (sk_seed, msg, opt_rand)."},
    {"hybrid128s_verify", py_hybrid128s_verify, METH_VARARGS,
     "Verify Ed25519+Polaron-128s hybrid signature using (pk, msg, sig)."},

    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef polaron_module = {
    PyModuleDef_HEAD_INIT,
    "_polaron",
    "Native C99 + x86_64 SIMD bindings for libpolaron post-quantum signatures.",
    -1,
    PolaronMethods,
    NULL,
    NULL,
    NULL,
    NULL
};

PyMODINIT_FUNC PyInit__polaron(void) {
    PyObject *m = PyModule_Create(&polaron_module);
    if (!m) return NULL;

    PyModule_AddIntConstant(m, "POLARON128F_SK_BYTES", (long)POLARON128F_SK_BYTES);
    PyModule_AddIntConstant(m, "POLARON128F_PK_BYTES", (long)POLARON128F_PK_BYTES);
    PyModule_AddIntConstant(m, "POLARON128F_SIG_BYTES", (long)POLARON128F_SIG_BYTES);

    PyModule_AddIntConstant(m, "POLARON128S_SK_BYTES", (long)POLARON128S_SK_BYTES);
    PyModule_AddIntConstant(m, "POLARON128S_PK_BYTES", (long)POLARON128S_PK_BYTES);
    PyModule_AddIntConstant(m, "POLARON128S_SIG_BYTES", (long)POLARON128S_SIG_BYTES);

    PyModule_AddIntConstant(m, "HYBRID128F_SK_BYTES", (long)POLARON_HYBRID_128F_SK_BYTES);
    PyModule_AddIntConstant(m, "HYBRID128F_PK_BYTES", (long)POLARON_HYBRID_128F_PK_BYTES);
    PyModule_AddIntConstant(m, "HYBRID128F_SIG_BYTES", (long)POLARON_HYBRID_128F_SIG_BYTES);

    PyModule_AddIntConstant(m, "HYBRID128S_SK_BYTES", (long)POLARON_HYBRID_128S_SK_BYTES);
    PyModule_AddIntConstant(m, "HYBRID128S_PK_BYTES", (long)POLARON_HYBRID_128S_PK_BYTES);
    PyModule_AddIntConstant(m, "HYBRID128S_SIG_BYTES", (long)POLARON_HYBRID_128S_SIG_BYTES);

    return m;
}

// bsslserve is a BoringSSL echo server for interop tests. Certificates,
// delegated credentials and keys are files: certificates and credentials in
// DER, keys in PEM.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <brotli/encode.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

static const char *alps_proto;
static uint8_t alps_settings[4096];
static size_t alps_settings_len;
static int alps_new;
static SSL_CREDENTIAL *dc_cred;

static void fail(const char *what) {
  printf("error: %s\n", what);
  ERR_print_errors_fp(stdout);
  exit(1);
}

static CRYPTO_BUFFER *read_der(const char *path) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) fail(path);
  static uint8_t buf[1 << 16];
  size_t n = fread(buf, 1, sizeof(buf), f);
  fclose(f);
  return CRYPTO_BUFFER_new(buf, n, NULL);
}

static EVP_PKEY *read_key(const char *path) {
  FILE *f = fopen(path, "r");
  if (f == NULL) fail(path);
  EVP_PKEY *k = PEM_read_PrivateKey(f, NULL, NULL, NULL);
  fclose(f);
  if (k == NULL) fail(path);
  return k;
}

static int compress_brotli(SSL *ssl, CBB *out, const uint8_t *in, size_t in_len) {
  size_t len = BrotliEncoderMaxCompressedSize(in_len);
  uint8_t *buf;
  if (!CBB_reserve(out, &buf, len) ||
      !BrotliEncoderCompress(BROTLI_DEFAULT_QUALITY, BROTLI_DEFAULT_WINDOW, BROTLI_MODE_GENERIC, in_len, in, &len, buf) ||
      !CBB_did_write(out, len)) {
    return 0;
  }
  printf("compressed %zu\n", in_len);
  fflush(stdout);
  return 1;
}

static int select_alpn(SSL *ssl, const uint8_t **out, uint8_t *out_len, const uint8_t *in, unsigned in_len, void *arg) {
  size_t want = strlen(alps_proto);
  for (unsigned i = 0; i < in_len; i += 1 + in[i]) {
    if (in[i] == want && i + 1 + want <= in_len && memcmp(in + i + 1, alps_proto, want) == 0) {
      *out = in + i + 1;
      *out_len = in[i];
      return SSL_TLSEXT_ERR_OK;
    }
  }
  return SSL_TLSEXT_ERR_NOACK;
}

static void info(const SSL *ssl, int where, int ret) {
  if (where & SSL_CB_READ_ALERT) {
    printf("alert %d %s\n", ret & 0xff, SSL_alert_desc_string_long(ret));
    fflush(stdout);
  }
  if (where & SSL_CB_HANDSHAKE_DONE) {
    printf("delegated credential %d\n", dc_cred != NULL && SSL_get0_selected_credential(ssl) == dc_cred);
    fflush(stdout);
  }
}

int main(int argc, char **argv) {
  int port = 4433;
  const char *cert = NULL, *key = NULL, *dc = NULL, *dc_key = NULL;
  int brotli = 0;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-port") && i + 1 < argc) {
      port = atoi(argv[++i]);
    } else if (!strcmp(argv[i], "-cert") && i + 1 < argc) {
      cert = argv[++i];
    } else if (!strcmp(argv[i], "-key") && i + 1 < argc) {
      key = argv[++i];
    } else if (!strcmp(argv[i], "-dc") && i + 1 < argc) {
      dc = argv[++i];
    } else if (!strcmp(argv[i], "-dc-key") && i + 1 < argc) {
      dc_key = argv[++i];
    } else if (!strcmp(argv[i], "-alps") && i + 1 < argc) {
      char *arg = argv[++i], *eq = strchr(arg, '=');
      if (eq == NULL) fail("-alps wants proto=hex");
      *eq = 0;
      alps_proto = arg;
      for (const char *h = eq + 1; h[0] && h[1] && alps_settings_len < sizeof(alps_settings); h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        alps_settings[alps_settings_len++] = v;
      }
    } else if (!strcmp(argv[i], "-alps-new")) {
      alps_new = 1;
    } else if (!strcmp(argv[i], "-brotli")) {
      brotli = 1;
    } else {
      fail(argv[i]);
    }
  }
  if (cert == NULL || key == NULL) fail("-cert and -key are required");

  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL_CTX_set_info_callback(ctx, info);
  CRYPTO_BUFFER *leaf = read_der(cert);
  if (dc != NULL) {
    if (dc_key == NULL) fail("-dc needs -dc-key");
    dc_cred = SSL_CREDENTIAL_new_delegated();
    if (!SSL_CREDENTIAL_set1_cert_chain(dc_cred, &leaf, 1) ||
        !SSL_CREDENTIAL_set1_delegated_credential(dc_cred, read_der(dc)) ||
        !SSL_CREDENTIAL_set1_private_key(dc_cred, read_key(dc_key)) ||
        !SSL_CTX_add1_credential(ctx, dc_cred)) {
      fail("delegated credential");
    }
  }
  SSL_CREDENTIAL *x509 = SSL_CREDENTIAL_new_x509();
  if (!SSL_CREDENTIAL_set1_cert_chain(x509, &leaf, 1) ||
      !SSL_CREDENTIAL_set1_private_key(x509, read_key(key)) ||
      !SSL_CTX_add1_credential(ctx, x509)) {
    fail("certificate");
  }
  SSL_CREDENTIAL_free(x509);
  if (brotli && !SSL_CTX_add_cert_compression_alg(ctx, TLSEXT_cert_compression_brotli, compress_brotli, NULL)) {
    fail("brotli");
  }
  if (alps_proto != NULL) SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);

  int ln = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(ln, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port)};
  if (bind(ln, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(ln, 8) != 0) fail("listen");
  printf("ACCEPT\n");
  fflush(stdout);
  for (;;) {
    int fd = accept(ln, NULL, NULL);
    if (fd < 0) continue;
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (alps_proto != NULL) {
      SSL_set_alps_use_new_codepoint(ssl, alps_new);
      SSL_add_application_settings(ssl, (const uint8_t *)alps_proto, strlen(alps_proto), alps_settings, alps_settings_len);
    }
    if (SSL_accept(ssl) == 1) {
      printf("handshake ok\n");
      fflush(stdout);
      char buf[16384];
      int n;
      while ((n = SSL_read(ssl, buf, sizeof(buf))) > 0) {
        if (SSL_write(ssl, buf, n) != n) break;
      }
    } else {
      printf("handshake failed\n");
      ERR_print_errors_fp(stdout);
      fflush(stdout);
    }
    SSL_free(ssl);
    close(fd);
  }
}

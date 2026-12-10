// NZBGet's TLS client: the OpenSSL calls of nzbget's TlsSocket::Start, in
// its order, with no cipher override (NZBGet's default), then one HTTP/1.0
// request and SSL_shutdown as TlsSocket::Close. client TAG SLEEP URL...
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void result(const char *tag, const char *url, int ok, const char *detail) {
	printf("{\"client\":\"nzbget\",\"test\":\"%s\",\"url\":\"%s\",\"ok\":%s,\"detail\":\"%s\"}\n",
	       tag, url, ok ? "true" : "false", detail);
	fflush(stdout);
}

static void fetch(const char *tag, const char *url) {
	char host[256], port[8] = "443", path[1024] = "/";
	if (sscanf(url, "https://%255[^:/]:%7[0-9]%1023s", host, port, path) < 1) {
		result(tag, url, 0, "bad url");
		return;
	}
	struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *ai;
	if (getaddrinfo(host, port, &hints, &ai) != 0) {
		result(tag, url, 0, "resolve");
		return;
	}
	int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
	if (fd < 0 || connect(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
		freeaddrinfo(ai);
		result(tag, url, 0, "connect");
		return;
	}
	freeaddrinfo(ai);

	SSL_CTX *ctx = SSL_CTX_new(TLS_method());
	X509_STORE *store = X509_STORE_new();
	X509_STORE_load_file(store, "/certs/ca.pem");
	SSL_CTX_set1_cert_store(ctx, store);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	SSL *ssl = SSL_new(ctx);
	SSL_set_tlsext_host_name(ssl, host);
	SSL_set_fd(ssl, fd);
	// After SSL_new, so this SSL keeps the context's earlier minimum.
	SSL_CTX_set_min_proto_version(ctx, SSL3_VERSION);
	if (SSL_connect(ssl) < 1) {
		char err[256];
		ERR_error_string_n(ERR_get_error(), err, sizeof err);
		result(tag, url, 0, err);
	} else {
		char req[1400], buf[4096], status[64] = "";
		snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: lab/nzbget/%s\r\n\r\n", path, host, tag);
		SSL_write(ssl, req, strlen(req));
		int n, got = 0;
		while ((n = SSL_read(ssl, buf, sizeof buf - 1)) > 0) {
			if (!got) {
				buf[n] = 0;
				sscanf(buf, "%63[^\r\n]", status);
			}
			got += n;
		}
		if (SSL_shutdown(ssl) == 0)
			SSL_shutdown(ssl);
		result(tag, url, got > 0, status);
	}
	SSL_free(ssl);
	SSL_CTX_free(ctx);
	X509_STORE_free(store);
	close(fd);
}

int main(int argc, char **argv) {
	if (argc < 3)
		return 2;
	for (int i = 3; i < argc; i++)
		fetch(argv[1], argv[i]);
	sleep(atoi(argv[2]));
	return 0;
}

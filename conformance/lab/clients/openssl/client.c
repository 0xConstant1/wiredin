// A plain OpenSSL client: a context per connection with OpenSSL's defaults
// and the server name, one HTTP/1.0 request read until the server closes,
// then SSL_shutdown. client TAG SLEEP URL... ("post:URL" POSTs 1 KiB)
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void result(const char *tag, const char *url, int ok, const char *detail) {
	printf("{\"client\":\"openssl\",\"test\":\"%s\",\"url\":\"%s\",\"ok\":%s,\"detail\":\"%s\"}\n",
	       tag, url, ok ? "true" : "false", detail);
	fflush(stdout);
}

static void fetch(const char *tag, const char *url) {
	char host[256], port[8] = "443", path[1024] = "/";
	int post = strncmp(url, "post:", 5) == 0;
	if (sscanf(url + (post ? 5 : 0), "https://%255[^:/]:%7[0-9]%1023s", host, port, path) < 1) {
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
		snprintf(req, sizeof req, "%s %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: lab/openssl/%s\r\n%s\r\n",
		         post ? "POST" : "GET", path, host, tag,
		         post ? "Content-Type: application/octet-stream\r\nContent-Length: 1024\r\n" : "");
		SSL_write(ssl, req, strlen(req));
		if (post) {
			char body[1024] = {0};
			SSL_write(ssl, body, sizeof body);
		}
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

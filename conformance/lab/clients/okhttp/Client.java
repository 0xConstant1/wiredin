// OkHttp 4.11 on JSSE, configured as NZBHydra2 configures it: its default
// protocols and suites, with the server verified against a CA. Client TAG SLEEP URL...
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;
import okhttp3.*;

public class Client {
  static class LateBody extends RequestBody {
    @Override public MediaType contentType() { return MediaType.get("application/octet-stream"); }
    @Override public long contentLength() { return 1024; }
    @Override public void writeTo(okio.BufferedSink sink) throws java.io.IOException {
      try { Thread.sleep(500); } catch (InterruptedException e) { throw new java.io.InterruptedIOException(); }
      sink.write(new byte[1024]);
    }
  }
  static String esc(String s) { return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\""); }
  public static void main(String[] a) throws Exception {
    String tag = a[0]; int sleep = Integer.parseInt(a[1]);
    KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType()); ks.load(null, null);
    ks.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(new FileInputStream("/certs/ca.pem")));
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tmf.init(ks);
    X509TrustManager tm = (X509TrustManager) tmf.getTrustManagers()[0];
    SSLContext ctx = SSLContext.getInstance("TLS"); ctx.init(null, new TrustManager[]{tm}, null);
    OkHttpClient.Builder b = new OkHttpClient.Builder().sslSocketFactory(ctx.getSocketFactory(), tm);
    // LAB_TIMEOUT=call|read: which of OkHttp's deadlines ends a silent handshake.
    String limit = System.getenv("LAB_TIMEOUT");
    if ("call".equals(limit)) b.callTimeout(java.time.Duration.ofSeconds(2)).readTimeout(java.time.Duration.ofSeconds(60));
    if ("read".equals(limit)) b.readTimeout(java.time.Duration.ofSeconds(2));
    if (tag.equals("h1-slow")) b.readTimeout(java.time.Duration.ofSeconds(300));
    OkHttpClient c = b.build();
    for (int i = 2; i < a.length; i++) {
      String url = a[i];
      if (url.startsWith("wait:")) { Thread.sleep(1000L * Integer.parseInt(url.substring(5))); continue; }
      String base = "{\"client\":\"okhttp\",\"test\":\"" + tag + "\",\"url\":\"" + url + "\"";
      // "post:URL" POSTs 1 KiB; "late:URL" the same, its first byte 500 ms
      // after OkHttp asks for the body.
      Request.Builder req = new Request.Builder().header("User-Agent", "lab/okhttp/" + tag);
      if (url.startsWith("cookie:")) { url = url.substring(7); req.header("Cookie", "a=1; session=0123456789abcdefghijklmnop"); }
      if (url.startsWith("expect:")) { url = "post:" + url.substring(7); req.header("Expect", "100-continue"); }
      if (url.startsWith("post:")) req.url(url.substring(5)).post(RequestBody.create(new byte[1024], MediaType.get("application/octet-stream")));
      else if (url.startsWith("late:")) req.url(url.substring(5)).post(new LateBody());
      else req.url(url);
      try (Response r = c.newCall(req.build()).execute()) {
        r.body().string();
        System.out.println(base + ",\"ok\":true,\"proto\":\"" + r.protocol() + "\",\"status\":" + r.code() + "}");
      } catch (Exception e) {
        StringBuilder sb = new StringBuilder();
        for (Throwable t = e; t != null; t = t.getCause()) sb.append(t).append(" <- ");
        System.out.println(base + ",\"ok\":false,\"error\":\"" + esc(sb.toString()) + "\"}");
      }
    }
    Thread.sleep(sleep * 1000L);
    System.exit(0);
  }
}

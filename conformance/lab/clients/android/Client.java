// The okhttp client's runs as an Android app: a default OkHttp 5 client on
// the platform's TLS (Conscrypt), which trusts the lab's CA through the app's network
// security config. Its hosts are the probe beside it, on the device itself.
//
// am instrument -w -e tag TAG -e sleep SLEEP -e urls "URL URL..." lab.okhttp0/lab.okhttp.Client
package lab.okhttp;

import android.app.Instrumentation;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;
import java.net.InetAddress;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import okhttp3.MediaType;
import okhttp3.OkHttp;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;

public class Client extends Instrumentation {
  private static final MediaType OCTETS = MediaType.get("application/octet-stream");

  /** A body whose first octet comes 500 ms after OkHttp asks for it. */
  static class LateBody extends RequestBody {
    @Override public MediaType contentType() { return OCTETS; }
    @Override public long contentLength() { return 1024; }
    @Override public void writeTo(okio.BufferedSink sink) throws java.io.IOException {
      try {
        Thread.sleep(500);
      } catch (InterruptedException e) {
        throw new java.io.InterruptedIOException();
      }
      sink.write(new byte[1024]);
    }
  }

  private Bundle args;

  @Override public void onCreate(Bundle args) {
    super.onCreate(args);
    this.args = args;
    start();
  }

  @Override public void onStart() {
    // What a phone's Conscrypt, which Google Play updates, offers by itself
    // (testdata/stacks/android-okhttp.hex). An emulator's image has an older one, which
    // leaves the first group out.
    System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519,secp256r1,secp384r1");
    // An app built by Gradle gets this from the library's manifest.
    OkHttp.INSTANCE.initialize(getTargetContext());
    try {
      run(args.getString("tag"), Integer.parseInt(args.getString("sleep")),
          args.getString("urls").split(" "));
    } catch (Exception e) {
      Log.e("lab", "run", e);
    }
    // As the desktop client's exit: the kernel closes what the pool still holds.
    Process.killProcess(Process.myPid());
  }

  private static void run(String tag, int sleep, String[] urls) throws Exception {
    OkHttpClient.Builder b = new OkHttpClient.Builder()
        .dns(host -> Collections.singletonList(InetAddress.getByName("127.0.0.1")));
    if (tag.equals("h1-slow")) b.readTimeout(300, TimeUnit.SECONDS);
    OkHttpClient client = b.build();
    for (String arg : urls) {
      int colon = arg.indexOf(':');
      String word = arg.startsWith("https:") ? "" : arg.substring(0, colon);
      String url = word.isEmpty() ? arg : arg.substring(colon + 1);
      if (word.equals("wait")) {
        Thread.sleep(1000L * Integer.parseInt(url));
        continue;
      }
      Request.Builder req = new Request.Builder().url(url);
      switch (word) {
        case "cookie":
          req.header("Cookie", "a=1; session=0123456789abcdefghijklmnop");
          break;
        case "expect":
          req.header("Expect", "100-continue").post(RequestBody.create(new byte[1024], OCTETS));
          break;
        case "post":
          req.post(RequestBody.create(new byte[1024], OCTETS));
          break;
        case "late":
          req.post(new LateBody());
          break;
        default:
      }
      try (Response r = client.newCall(req.build()).execute()) {
        r.body().string();
        Log.i("lab", tag + " " + arg + " " + r.protocol() + " " + r.code());
      } catch (Exception e) {
        Log.i("lab", tag + " " + arg + " " + e);
      }
    }
    // Half a second more, in which OkHttp writes what an error left it to, as an app that
    // lives on would.
    Thread.sleep(1000L * sleep + 500);
  }
}

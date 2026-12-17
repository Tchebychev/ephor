import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.http.HttpRequest;

class SsrfDemo {
    URLConnection openUnsafe(String userUrl) throws Exception {
        // ruleid: sast.java.ssrf-url
        return new URL(userUrl).openConnection();
    }

    HttpRequest buildUnsafe(String userUrl) {
        // ruleid: sast.java.ssrf-url
        return HttpRequest.newBuilder(URI.create(userUrl)).build();
    }

    URLConnection openSafe() throws Exception {
        // ok: sast.java.ssrf-url
        return new URL("https://api.example.com/health").openConnection();
    }

    HttpRequest buildSafe() {
        // ok: sast.java.ssrf-url
        return HttpRequest.newBuilder(URI.create("https://api.example.com/status")).build();
    }
}

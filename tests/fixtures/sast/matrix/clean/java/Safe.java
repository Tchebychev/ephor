import java.io.DataInputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.http.HttpRequest;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

public class Safe {
    byte[] strongSha256Digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    ResultSet findUserParameterized(Connection conn, String userId) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT id, email FROM users WHERE id = ?");
        ps.setString(1, userId);
        return ps.executeQuery();
    }

    ResultSet countUsersStatic(Statement stmt) throws Exception {
        return stmt.executeQuery("SELECT count(*) FROM users");
    }

    Process listDirectorySafe(String userDir) throws Exception {
        return new ProcessBuilder("ls", "-la", userDir).start();
    }

    Process checkUptimeStatic() throws Exception {
        return Runtime.getRuntime().exec("uptime");
    }

    String readStructuredUtf(InputStream in) throws Exception {
        return new DataInputStream(in).readUTF();
    }

    URLConnection fetchHealthStatic() throws Exception {
        return new URL("https://api.example.com/health").openConnection();
    }

    HttpRequest buildStatusRequestStatic() {
        return HttpRequest.newBuilder(URI.create("https://api.example.com/status")).build();
    }
}

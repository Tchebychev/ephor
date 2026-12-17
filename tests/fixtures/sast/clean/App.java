import java.io.DataInputStream;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

class App {
    byte[] strongDigest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    ResultSet findUserSafe(Connection conn, String userId) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, userId);
        return ps.executeQuery();
    }

    Process listDirSafe(String userDir) throws Exception {
        return new ProcessBuilder("ls", "-la", userDir).start();
    }

    String readSafePayload(InputStream in) throws Exception {
        return new DataInputStream(in).readUTF();
    }

    URLConnection fetchHealthSafe() throws Exception {
        return new URL("https://api.example.com/health").openConnection();
    }
}

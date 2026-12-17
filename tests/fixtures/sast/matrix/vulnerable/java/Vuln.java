import java.beans.XMLDecoder;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.http.HttpRequest;
import java.security.MessageDigest;
import java.sql.ResultSet;
import java.sql.Statement;

public class Vuln {
    byte[] legacyMd5Digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data);
    }

    ResultSet findUserConcat(Statement stmt, String userId) throws Exception {
        return stmt.executeQuery("SELECT id, email FROM users WHERE id = " + userId);
    }

    int deleteSessionFormat(Statement stmt, String token) throws Exception {
        return stmt.executeUpdate(
            String.format("DELETE FROM sessions WHERE token = '%s'", token)
        );
    }

    Process pingHostRuntime(String host) throws Exception {
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    Process runShellCommand(String userCmd) throws Exception {
        return new ProcessBuilder("sh", "-c", userCmd).start();
    }

    Object deserializeInline(InputStream in) throws Exception {
        return new ObjectInputStream(in).readObject();
    }

    Object deserializeStream(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }

    Object deserializeXml(InputStream in) {
        return new XMLDecoder(in).readObject();
    }

    URLConnection fetchRemoteUrl(String userUrl) throws Exception {
        return new URL(userUrl).openConnection();
    }

    HttpRequest buildRemoteRequest(String webhookUrl) {
        return HttpRequest.newBuilder(URI.create(webhookUrl)).build();
    }
}

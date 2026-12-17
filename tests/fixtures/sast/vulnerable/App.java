import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.net.URLConnection;
import java.security.MessageDigest;
import java.sql.ResultSet;
import java.sql.Statement;

class App {
    byte[] weakDigest(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data);
    }

    ResultSet findUser(Statement stmt, String userId) throws Exception {
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
    }

    Process pingHost(String host) throws Exception {
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    Object decodePayload(InputStream in) throws Exception {
        return new ObjectInputStream(in).readObject();
    }

    URLConnection fetchRemote(String userUrl) throws Exception {
        return new URL(userUrl).openConnection();
    }
}

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

class SqlDemo {
    ResultSet queryUnsafeConcat(Statement stmt, String userId) throws Exception {
        // ruleid: sast.java.sql-injection
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
    }

    ResultSet queryUnsafeFormat(Statement stmt, String userName) throws Exception {
        // ruleid: sast.java.sql-injection
        return stmt.executeQuery(String.format("SELECT * FROM users WHERE name = '%s'", userName));
    }

    ResultSet querySafeStatic(Statement stmt) throws Exception {
        // ok: sast.java.sql-injection
        return stmt.executeQuery("SELECT count(*) FROM users");
    }

    ResultSet querySafePrepared(Connection conn, String userId) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, userId);
        // ok: sast.java.sql-injection
        return ps.executeQuery();
    }
}

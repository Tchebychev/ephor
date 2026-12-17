import java.security.MessageDigest;

class HashDemo {
    void unsafe() throws Exception {
        // ruleid: sast.java.weak-hash-md5
        MessageDigest.getInstance("MD5");
    }

    void safe() throws Exception {
        // ok: sast.java.weak-hash-md5
        MessageDigest.getInstance("SHA-256");
    }
}

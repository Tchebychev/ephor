import java.beans.XMLDecoder;
import java.io.DataInputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;

class DeserializationDemo {
    Object readUnsafeInline(InputStream in) throws Exception {
        // ruleid: sast.java.unsafe-deserialization
        return new ObjectInputStream(in).readObject();
    }

    Object readUnsafeVar(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        // ruleid: sast.java.unsafe-deserialization
        return ois.readObject();
    }

    Object readUnsafeXml(InputStream in) {
        // ruleid: sast.java.unsafe-deserialization
        return new XMLDecoder(in).readObject();
    }

    String readSafePrimitive(InputStream in) throws Exception {
        // ok: sast.java.unsafe-deserialization
        return new DataInputStream(in).readUTF();
    }
}

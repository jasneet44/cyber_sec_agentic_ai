import java.io.*;

public class InsecureDeserialization {

    public Object loadUserData(byte[] serializedData) throws Exception {
        // Insecure deserialization vulnerability
        ByteArrayInputStream bis = new ByteArrayInputStream(serializedData);
        ObjectInputStream ois = new ObjectInputStream(bis);
        Object userData = ois.readObject();
        ois.close();
        return userData;
    }

    public void processObject(String filename) throws Exception {
        // Insecure deserialization vulnerability
        FileInputStream fis = new FileInputStream(filename);
        ObjectInputStream ois = new ObjectInputStream(fis);
        Object obj = ois.readObject();
        ois.close();

        // Dangerous: calling execute on deserialized object
        if (obj instanceof Executable) {
            ((Executable) obj).execute();
        }
    }

    interface Executable {
        void execute();
    }
}

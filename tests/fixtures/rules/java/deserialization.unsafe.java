import javax.servlet.http.HttpServletRequest;
import java.io.ObjectInputStream;

public class DeserializationUnsafe {
    public Object restore(HttpServletRequest request) throws Exception {
        ObjectInputStream stream = new ObjectInputStream(request.getInputStream());
        return stream.readObject();
    }
}

package directory;

import javax.naming.directory.DirContext;

public class Lookup {
    public static Object find(DirContext context, String user) throws Exception {
        String filter = "(uid={0})";
        Object[] args = new Object[] { user };
        return context.search("ou=people,dc=example,dc=com", filter, args, null).next();
    }
}

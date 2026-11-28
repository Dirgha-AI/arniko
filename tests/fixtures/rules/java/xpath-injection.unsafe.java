package directory;

import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;

public class Query {
    public static String name(XPath xpath, Object document, HttpServletRequest request) throws Exception {
        String user = request.getParameter("user");
        return xpath.evaluate("/users/user[name='" + user + "']/name", document);
    }
}

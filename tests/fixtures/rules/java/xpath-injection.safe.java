package directory;

import java.util.Map;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;

public class Query {
    public static String name(XPath xpath, Object document, Map<String, String> variables) throws Exception {
        xpath.setXPathVariableResolver(name -> variables.get(name.getLocalPart()));
        return (String) xpath.evaluate("/users/user[name=$u]/name", document, XPathConstants.STRING);
    }
}

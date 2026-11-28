
package fixtures;

import javax.xml.namespace.QName;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;

public class Lookup {
    static String find(Document document, String name) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        xpath.setXPathVariableResolver(variable -> variable.equals(new QName("name")) ? name : null);
        return xpath.evaluate("//user[name=$name]/email", document);
    }
}

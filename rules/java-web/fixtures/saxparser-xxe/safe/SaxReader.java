import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;

final class SaxReader {
    SAXParser parser() throws Exception {
        SAXParserFactory factory = SAXParserFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setXIncludeAware(false);
        return factory.newSAXParser();
    }
}

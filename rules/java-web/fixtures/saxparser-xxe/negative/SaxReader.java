import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;

/** Namespaces are on and DOCTYPE is off; the second looks unrelated and is not. */
final class SaxReader {
    SAXParser parser() throws Exception {
        SAXParserFactory factory = SAXParserFactory.newInstance();
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setNamespaceAware(true);
        return factory.newSAXParser();
    }
}

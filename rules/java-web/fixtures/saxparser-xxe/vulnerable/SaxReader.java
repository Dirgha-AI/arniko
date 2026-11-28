import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;

final class SaxReader {
    SAXParser parser() throws Exception {
        SAXParserFactory factory = SAXParserFactory.newInstance();
        return factory.newSAXParser();
    }
}

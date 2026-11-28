import xml.dom.minidom
import xml.sax


def parse_document(payload):
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, False)
    return xml.dom.minidom.parseString(payload, parser)

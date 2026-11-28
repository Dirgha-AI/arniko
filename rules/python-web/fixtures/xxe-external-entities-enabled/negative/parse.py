import logging
import xml.sax

log = logging.getLogger(__name__)


def describe_parser(parser):
    enabled = parser.getFeature(xml.sax.handler.feature_external_ges)
    if enabled:
        log.warning("this parser resolves external general entities")
    return {"external_ges": enabled}

import logging

logger = logging.getLogger(__name__)


def report(token_count):
    logger.debug("token count: %d", token_count)

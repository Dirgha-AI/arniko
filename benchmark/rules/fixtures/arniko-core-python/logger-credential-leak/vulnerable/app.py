import logging

logger = logging.getLogger(__name__)


def login(api_key):
    logger.info("api_key=%s", api_key)

import logging

logger = logging.getLogger(__name__)


def login(api_key, password):
    logger.info("api_key=%s", api_key)
    logger.debug(f"password={password}")

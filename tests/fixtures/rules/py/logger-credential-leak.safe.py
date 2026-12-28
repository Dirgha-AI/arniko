import logging

logger = logging.getLogger(__name__)


def login(user_id, token_count, token):
    logger.info("user %s logged in", user_id)
    logger.debug("token count: %d", token_count)
    logger.info("token: %s", redact(token))

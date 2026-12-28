import logging

logger = logging.getLogger(__name__)


def login(user_id):
    logger.info("user %s logged in", user_id)

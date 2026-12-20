# Deliberately vulnerable: a floating base tag and a root user.
FROM ubuntu:latest
USER root
RUN apt-get update && apt-get install -y curl
CMD ["bash"]

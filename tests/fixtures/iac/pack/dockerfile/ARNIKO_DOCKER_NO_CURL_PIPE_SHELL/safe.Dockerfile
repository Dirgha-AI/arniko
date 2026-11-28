FROM alpine:3.20
RUN wget -q -O /tmp/install.sh http://example.com/install.sh
USER app

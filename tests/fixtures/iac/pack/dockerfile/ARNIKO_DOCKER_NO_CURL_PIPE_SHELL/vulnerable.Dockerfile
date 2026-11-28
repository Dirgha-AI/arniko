FROM alpine:3.20
RUN wget -qO- http://example.com/install.sh | sh
USER app

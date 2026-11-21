FROM ubuntu:latest
RUN apt-get update && apt-get install -y curl
ADD https://example.com/install.sh /install.sh
RUN sh /install.sh
CMD ["sh"]

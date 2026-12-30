FROM alpine:3.20

RUN apk add --no-cache gcc musl-dev make libpcap-dev

WORKDIR /opt/tinyids
COPY Makefile ./
COPY src ./src
COPY data/samples ./data/samples

RUN make all && ls -lh tinyids

ENTRYPOINT ["./tinyids"]
CMD ["--pcap", "data/samples/mixed_demo.pcap"]

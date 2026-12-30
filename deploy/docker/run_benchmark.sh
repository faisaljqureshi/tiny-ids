#!/bin/sh
set -eu

docker build -t tinyids-bench -f deploy/docker/Dockerfile .
docker run --rm --memory=128m --memory-swap=128m --cpus=1 tinyids-bench --pcap data/samples/mixed_demo.pcap

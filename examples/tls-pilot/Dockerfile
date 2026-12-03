FROM python:3.13-alpine3.23@sha256:bf88c40985006a79ca25458159a4da1dffc457f9ae234e948b2d6df56ca5ebd2
RUN apk add --no-cache nginx openssl
WORKDIR /key-rodeo
ENTRYPOINT ["python3", "-B", "key-rodeo", "tls-pilot"]

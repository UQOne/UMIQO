FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY pkg/ pkg/
COPY build/linux/ build/linux/
RUN sh build/linux/build.sh

FROM ubuntu:24.04
WORKDIR /opt/umiqo
ENV XDG_DATA_HOME=/var/lib
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/umiqo
COPY --from=build /src/out/umiqo out/umiqo
COPY --from=build /src/pkg/logix/contracts/counter.logix pkg/logix/contracts/
COPY --from=build /src/build/linux/start.sh build/linux/
USER 10001:10001
ENTRYPOINT ["sh", "/opt/umiqo/build/linux/start.sh"]
CMD ["-help"]

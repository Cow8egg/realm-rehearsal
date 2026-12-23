FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/* /usr/bin/pebble
WORKDIR /app
COPY --chmod=0555 target/dependency/*.jar lib/
COPY --chmod=0555 target/classes/lab/api/*.class classes/lab/api/
USER 10001:10001
ENTRYPOINT ["java", "-Xmx192m", "-cp", "classes:lib/*", "lab.api.Tickets"]

# Multi-stage build for zm-iam-service.
# Stage 1: Maven builds the fat jar.
# Stage 2: minimal JRE image runs it.

FROM maven:3-eclipse-temurin-25 AS builder
WORKDIR /workspace

# Copy pom first for better layer caching — dependencies re-resolve only when
# pom.xml changes, not on every source edit.
COPY pom.xml .
RUN mvn -B -q dependency:go-offline

COPY src ./src
RUN mvn -B -q package -DskipTests

# ─────────────────────────────────────────────────────────────

FROM eclipse-temurin:25-jre-alpine
WORKDIR /app

# curl is used by the Docker HEALTHCHECK below.
RUN apk add --no-cache curl

COPY --from=builder /workspace/target/*.jar /app/app.jar

# Not root: whoever breaks into the application does not own the container.
# The service writes no files of its own (database, Keycloak and Kafka only);
# the jar stays owned by root and readable, /tmp stays writable for the JVM.
RUN addgroup -S iam && adduser -S -G iam iam
USER iam

EXPOSE 8383

# Container healthcheck: hits Spring Boot Actuator's liveness probe. Non-200
# → docker marks the container as unhealthy → compose/orchestrator can act.
HEALTHCHECK --interval=15s --timeout=3s --start-period=45s --retries=5 \
  CMD curl -fsS http://localhost:8383/actuator/health/liveness || exit 1

ENTRYPOINT ["java", "-jar", "app.jar"]

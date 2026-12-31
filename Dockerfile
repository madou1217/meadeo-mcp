# syntax=docker/dockerfile:1
FROM node:24.15.0-bookworm-slim@sha256:4e6b70dd6cbfc88c8157ba19aa3d9f9cce6ba4703576d55459e45efcbc9c5f5d AS node
WORKDIR /issuer
COPY deploy/m3-issuer/package*.json ./
RUN npm ci --omit=dev --ignore-scripts

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS wheel
WORKDIR /build
COPY deploy/m11/build-requirements.txt ./
RUN pip install --no-cache-dir --require-hashes -r build-requirements.txt
COPY . .
RUN mkdir dist && python -c 'import uv_build; uv_build.build_wheel("dist"); uv_build.build_sdist("dist")'

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
ARG SOURCE_COMMIT
ARG SOURCE_MANIFEST_SHA256
LABEL org.opencontainers.image.title="meadeo-self" org.opencontainers.image.revision=$SOURCE_COMMIT meadeo.source-manifest.sha256=$SOURCE_MANIFEST_SHA256
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /issuer/node_modules /opt/meadeo/deploy/m3-issuer/node_modules
COPY --from=wheel /build/dist /opt/artifacts
COPY locks/m0/sdk.txt locks/m4/websockets.txt /opt/locks/
RUN pip install --no-cache-dir --require-hashes -r /opt/locks/sdk.txt -r /opt/locks/websockets.txt && pip install --no-deps /opt/artifacts/*.whl
WORKDIR /opt/meadeo
COPY deploy/m3-issuer/*.py deploy/m3-issuer/*.mjs deploy/m3-issuer/package*.json ./deploy/m3-issuer/
COPY deploy/m11 ./deploy/m11
COPY source-manifest.json ./source-manifest.json
RUN groupadd --gid 1000 meadeo && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /data meadeo && mkdir -p /data/server /data/issuer && chown -R 1000:1000 /data && chmod 700 /data /data/server /data/issuer
USER 1000:1000
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s CMD ["python", "deploy/m11/stack.py", "health", "--data", "/data"]
ENTRYPOINT ["python", "deploy/m11/stack.py", "serve", "--data", "/data", "--relay"]
